//! Windows programs that give themselves away by their shape (detection stream, item 7): packed or
//! encrypted payloads, a program inside a program, a signature copied from another file, padding
//! added to get past size limits. No rule pack and no hash list needed.
//!
//! What an ordinary program does, however rare, is not here on its own: UPX, Go, PyInstaller,
//! AutoIt, unsigned freeware and installers are all common on office machines. Each check asks for
//! something a developer has no reason to do, and all but the first two look only at programs
//! without a signature. Every finding is "suspicious": the user is asked, nothing is moved.

use crate::pe::{self, Pe};
use crate::rules::Severity;
use crate::Finding;

const MB: u64 = 1024 * 1024;

/// Protectors made to stop a program from being studied. Shareware uses them too, so they count
/// only on a program that also says nothing about itself.
const PROTECTORS: &[&str] = &["Themida", "WinLicense", "VMProtect", "Enigma", "ASPack", "Petite", "NsPack", "PECompact", "Perplex", "Upack", "Y0da"];

fn finding(rule: &str, vi: &str, en: &str) -> Finding {
    Finding {
        rule: format!("builtin.program_{rule}"),
        family: "program".into(),
        severity: Severity::Suspicious,
        message_vi: vi.into(),
        message_en: Some(en.into()),
        auto_quarantine: false,
    }
}

pub(crate) fn padded() -> Finding {
    finding(
        "padded",
        "Chương trình được độn thêm hàng chục MB rỗng: cách mã độc làm tệp quá lớn để phần mềm diệt virus bỏ qua.",
        "The program is stuffed with tens of megabytes of nothing: how malware grows too large for antivirus to check.",
    )
}

/// Findings for one file; nothing when it is not a Windows program.
pub fn findings(name: &str, b: &[u8]) -> Vec<Finding> {
    pe::parse(b).map(|p| judge(name, b.len() as u64, &p)).unwrap_or_default()
}

fn judge(name: &str, size: u64, p: &Pe) -> Vec<Finding> {
    let has = |f: &str| p.notable_imports.iter().any(|i| i == f);
    let mut out = Vec::new();

    if p.signature_altered {
        out.push(finding(
            "signature_altered",
            "Chương trình mang chữ ký số của một tệp khác, hoặc đã bị sửa sau khi ký: đừng mở, hãy tải lại từ trang chính thức.",
            "The program carries another file's signature, or was changed after it was signed: do not open it, download it again from the official site.",
        ));
    }
    if p.filler >= 10 * MB && p.filler * 10 >= size * 7 {
        out.push(padded());
    }
    // Signed by its real maker, which says nothing about who it answers to.
    if let Some(product) = p.product_name.as_deref().filter(|n| !p.dll && crate::msi::remote_agent(n)) {
        out.push(crate::msi::remote_agent_finding(product));
    }
    if p.signed && !p.signature_altered {
        return out;
    }

    if let Some(who) = p.claims_publisher.filter(|_| !p.dll) {
        out.push(finding(
            "fake_publisher",
            &format!("Chương trình tự nhận là của {who} nhưng không có chữ ký số: phần mềm thật của hãng này luôn được ký."),
            &format!("The program says it is made by {who} but is not signed: that company's real software always is."),
        ));
    }
    if !p.dll && crate::archive::lure_program(name) {
        out.push(finding(
            "named_like_paperwork",
            "Tên tệp giống giấy tờ (hoá đơn, báo giá, vận đơn…) nhưng đây là một chương trình không rõ của ai: mở nó là chạy chương trình.",
            "The file is named like paperwork (an invoice, a quotation, a waybill…) but it is a program with no known maker: opening it runs a program.",
        ));
    }
    if p.dotnet_obfuscator.as_deref() == Some("ConfuserEx") {
        out.push(finding(
            "obfuscated",
            "Chương trình bị xáo trộn mã bằng công cụ mã độc hay dùng (ConfuserEx) và không có chữ ký số.",
            "The program's code was scrambled with a tool malware often uses (ConfuserEx), and it is not signed.",
        ));
    }
    if !p.has_version_info && p.packer.as_deref().is_some_and(|k| PROTECTORS.contains(&k)) {
        out.push(finding(
            "protected",
            "Chương trình bị khoá mã để không ai xem được nó làm gì, không có chữ ký số và không ghi tên nhà sản xuất.",
            "The program's code is locked so nobody can see what it does, it is not signed, and it names no maker.",
        ));
    }
    // A stub around something much larger: the size of the code is what tells it from an editor or
    // a game that happens to ship a helper program.
    let code: u64 = p.sections.iter().filter(|s| s.exec).map(|s| u64::from(s.raw_size)).sum();
    let starts = ["createprocess", "winexec", "shellexecute", "shellexecuteex"].iter().any(|f| has(f));
    if p.embedded_program * 10 >= size * 8 && code <= 256 * 1024 && starts && p.installer.is_none() {
        out.push(finding(
            "carries_program",
            "Tệp này gần như chỉ là vỏ bọc: bên trong giấu một chương trình khác và sẽ chạy nó.",
            "The file is little more than a wrapper: it hides another program inside and starts it.",
        ));
    }
    // Writing code into another program and making it run there.
    let writes = has("writeprocessmemory") && has("virtualallocex");
    let steers = ["createremotethread", "queueuserapc", "setthreadcontext", "ntunmapviewofsection", "zwunmapviewofsection"].iter().any(|f| has(f));
    if writes && steers && !p.has_version_info && p.installer.is_none() {
        out.push(finding(
            "injects",
            "Chương trình có thể chèn mã vào chương trình khác đang chạy, không có chữ ký số và không ghi tên nhà sản xuất.",
            "The program can put its own code into other running programs, is not signed, and names no maker.",
        ));
    }
    // Mostly random bytes with nothing that explains them: no picture, archive, font or installer.
    if out.is_empty() && encrypted_payload(size, p) {
        out.push(finding(
            "encrypted_payload",
            "Phần lớn chương trình là dữ liệu bị mã hoá, không có chữ ký số: cách mã độc giấu phần chính của nó.",
            "Most of the program is encrypted data and it is not signed: how malware hides its main part.",
        ));
    }
    out
}

fn encrypted_payload(size: u64, p: &Pe) -> bool {
    if p.compressed_formats || p.installer.is_some() || p.packer.is_some() || p.autoit || !(32 * 1024..=16 * MB).contains(&size) {
        return false;
    }
    if p.dotnet {
        return p.random_ratio >= 0.6;
    }
    // Native programs keep tables that look random too, so the memory calls that unpack are asked for.
    let unpacks = ["virtualalloc", "virtualprotect"].iter().any(|f| p.notable_imports.iter().any(|i| i == f));
    !p.has_exports && unpacks && p.random_ratio >= 0.6
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::tests::{build, random, sign, version, with_resources};

    const CODE: u32 = 0x6000_0020;
    const DATA: u32 = 0xC000_0040;

    fn rules(name: &str, b: &[u8]) -> Vec<String> {
        findings(name, b).into_iter().map(|f| f.rule.trim_start_matches("builtin.program_").to_string()).collect()
    }

    fn plain(imports: &[(&str, &[&str])]) -> Vec<u8> {
        build(&[(".text", CODE, b"\x55\x8b\xec\x83\xe4\xf8".repeat(4000))], imports, false)
    }

    #[test]
    fn ordinary_programs_are_left_alone() {
        assert!(rules("UniKeyNT.exe", &plain(&[("KERNEL32.dll", &["CreateProcessW", "VirtualAlloc"])])).is_empty());
        // Unsigned and packed with UPX, as many small tools are.
        let upx = build(&[("UPX0", 0xE000_0020, vec![]), ("UPX1", 0xE000_0020, random(90_000, 3))], &[("KERNEL32.dll", &["VirtualProtect"])], false);
        assert!(rules("tool.exe", &upx).is_empty());
        // Injection calls in a library, or on their own, are what debuggers and input tools import.
        assert!(rules("a.exe", &plain(&[("KERNEL32.dll", &["WriteProcessMemory", "VirtualAllocEx"])])).is_empty());
        assert!(rules("not a program.exe", b"MZ").is_empty());
    }

    #[test]
    fn a_signature_must_be_the_files_own() {
        let good = sign(&plain(&[]));
        assert!(pe::parse(&good).unwrap().signed);
        assert!(rules("a.exe", &good).is_empty());
        // The same certificate table on a file with one byte of code changed.
        let mut bad = good.clone();
        bad[0x500] ^= 1;
        assert_eq!(rules("a.exe", &bad), ["signature_altered"]);
        // A signed file named like paperwork is the signed-file rail's business.
        assert!(rules("Hoa don 12.exe", &good).is_empty());
        assert_eq!(rules("Hoa don 12.exe", &plain(&[])), ["named_like_paperwork"]);
    }

    #[test]
    fn a_few_bytes_are_no_signature() {
        // The directory entry points at eight zero bytes at the end of the file.
        let mut b = plain(&[]);
        let at = b.len() as u32;
        b.extend([0u8; 8]);
        let entry = 0x84 + 20 + 96 + 4 * 8;
        b[entry..entry + 4].copy_from_slice(&at.to_le_bytes());
        b[entry + 4..entry + 8].copy_from_slice(&8u32.to_le_bytes());
        assert!(!pe::parse(&b).unwrap().signed);
        assert_eq!(rules("Hoa don 12.exe", &b), ["named_like_paperwork"]);
    }

    #[test]
    fn padding_counts_when_it_is_most_of_a_large_file() {
        let mut b = plain(&[]);
        b.resize(b.len() + 12 * MB as usize, 0);
        assert_eq!(rules("a.exe", &b), ["padded"]);
        let mut small = plain(&[]);
        small.resize(small.len() + 2 * MB as usize, 0);
        assert!(rules("a.exe", &small).is_empty());
    }

    #[test]
    fn encrypted_payloads_need_to_be_unexplained() {
        let imports: &[(&str, &[&str])] = &[("KERNEL32.dll", &["VirtualAlloc"])];
        let packed = |data: Vec<u8>| build(&[(".text", CODE, b"\x55\x8b\xec".repeat(3000)), (".data", DATA, data)], imports, false);
        assert_eq!(rules("a.exe", &packed(random(200_000, 7))), ["encrypted_payload"]);
        let mut picture = b"\x89PNG\r\n\x1a\n".to_vec();
        picture.extend(random(200_000, 7));
        assert!(rules("a.exe", &packed(picture)).is_empty());
        let no_unpacking = build(&[(".text", CODE, vec![0x90; 9000]), (".data", DATA, random(200_000, 7))], &[], false);
        assert!(rules("a.exe", &no_unpacking).is_empty());
    }

    #[test]
    fn a_program_in_the_resources_of_a_small_stub() {
        let inner = plain(&[]);
        let mut payload = 7u32.to_le_bytes().to_vec();
        payload.extend(inner.repeat(3));
        let imports: &[(&str, &[&str])] = &[("KERNEL32.dll", &["CreateProcessA"])];
        let dropper = with_resources(&[(".text", CODE, vec![0x90; 4096])], imports, &[(10, &payload)]);
        assert_eq!(pe::parse(&dropper).unwrap().embedded_program, payload.len() as u64);
        assert_eq!(rules("launcher.dll", &dropper), ["carries_program"]);
        // The same payload beside a real amount of code: a program that ships a helper.
        let app = with_resources(&[(".text", CODE, b"\x55\x8b\xec".repeat(150_000))], imports, &[(10, &payload)]);
        assert!(rules("app.exe", &app).is_empty());
    }

    #[test]
    fn publishers_that_always_sign() {
        let app = |who: &str| with_resources(&[(".text", CODE, vec![0x90; 4096])], &[], &[(16, &version(&[("CompanyName", who)]))]);
        assert_eq!(rules("chrome.exe", &app("Google LLC")), ["fake_publisher"]);
        assert!(rules("chrome.exe", &sign(&app("Google LLC"))).is_empty());
        assert!(rules("app.exe", &app("Cong ty ABC")).is_empty());
    }

    #[test]
    fn remote_control_agents_count_even_when_signed() {
        let app = |product: &str| sign(&with_resources(&[(".text", CODE, vec![0x90; 4096])], &[], &[(16, &version(&[("ProductName", product)]))]));
        assert_eq!(findings("a.exe", &app("ScreenConnect Client"))[0].rule, "builtin.remote_control_agent");
        assert!(findings("a.exe", &app("UltraViewer")).is_empty());
    }

    #[test]
    fn injection_protectors_and_scrambled_dotnet() {
        let calls: &[(&str, &[&str])] = &[("KERNEL32.dll", &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"])];
        assert_eq!(rules("a.exe", &plain(calls)), ["injects"]);
        let vmp = build(&[(".vmp0", CODE, random(50_000, 4))], &[], false);
        assert_eq!(rules("a.exe", &vmp), ["protected"]);
    }
}
