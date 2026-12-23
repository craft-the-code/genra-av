//! Writes the starting inputs for the fuzz targets (fuzz/seeds/<target>/) from the same builders
//! the unit tests use, so the fuzzer starts from files that reach deep into each parser instead of
//! guessing magic numbers. Run when a builder changes, then commit the files:
//!   cargo test -p genra-av-core --lib write_fuzz_seeds -- --ignored

use crate::{cabinet, extract, heur, iso, msi, pdf, pe, rar, rtf, sevenz, tar};
use std::path::PathBuf;

fn put(target: &str, name: &str, bytes: &[u8]) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds").join(target);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(name), bytes).unwrap();
}

/// The scan target reads its first byte as the file name's index (fuzz_targets/scan.rs).
fn scan_seed(name_index: u8, bytes: &[u8]) -> Vec<u8> {
    let mut v = vec![name_index];
    v.extend_from_slice(bytes);
    v
}

#[test]
#[ignore = "writes fuzz/seeds; run by hand"]
fn write_fuzz_seeds() {
    let vba = extract::tests::vba_project_bin();
    let docm = extract::tests::zip_of(&[
        ("[Content_Types].xml", br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/></Types>"#),
        ("word/vbaProject.bin", &vba),
        ("word/_rels/document.xml.rels", br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="http://example.invalid/t.dotm" TargetMode="External"/></Relationships>"#),
    ]);
    let zip = extract::tests::zip_of(&[("invoice.pdf.exe", b"MZ"), ("run.js", b"new ActiveXObject('WScript.Shell').Run('powershell -w hidden')")]);
    let lnk = heur::tests::lnk(0x28, "..\\..\\Windows\\System32\\cmd.exe", "/c powershell -w hidden -enc AAAA");
    let program = pe::tests::build(
        &[(".text", 0x6000_0020, b"\x55\x8b\xec".repeat(200)), ("UPX1", 0xE000_0020, pe::tests::random(2048, 5))],
        &[("KERNEL32.dll", &["VirtualAllocEx", "WriteProcessMemory", "LoadLibraryA"])],
        false,
    );
    let js = b"var s='';for(var i=0;i<9;i++){s+=String.fromCharCode(65+i)};eval(s);new ActiveXObject('WScript.Shell')";

    let image = iso::tests::image(&[("INVOICE.LNK", &lnk, false), ("UPDATE.DLL", &program, true)], &[("README.TXT", b"hello")]);
    let mut doc = b"%PDF-1.7\n1 0 obj <</Type/Catalog/OpenAction 2 0 R/Names<</J#61vaScript 3 0 R>>>> endobj\n".to_vec();
    doc.extend_from_slice(b"4 0 obj <</Type/ObjStm/N 1/First 4/Filter/FlateDecode>>\nstream\n");
    doc.extend_from_slice(&pdf::tests::deflate(b"2 0 obj <</S/Launch/F(cmd.exe)>> endobj"));
    doc.extend_from_slice(b"\nendstream endobj\ntrailer <</Root 1 0 R>>\n%%EOF\n");

    put("iso", "lnk-and-hidden-dll.iso", &image);
    put("pdf", "launch-in-objstm.pdf", &doc);
    put("scan", "iso", &scan_seed(12, &image));
    put("office", "vbaProject.bin", &vba);
    put("office", "remote-template.docm", &docm);
    put("ovba", "dir-container", &[0x01, 0x0f, 0xb0, 0x00, 0x41, 0x74, 0x74, 0x72, 0x69, 0x62, 0x75, 0x74, 0x00, 0x65]);
    put("lnk", "hidden-cmd.lnk", &lnk);
    put("pe", "packed-injector.exe", &program);
    put("pe", "stub-with-program.dll", &pe::tests::with_resources(&[(".text", 0x6000_0020, vec![0x90; 512])], &[("KERNEL32.dll", &["WinExec"])], &[(10, &program), (16, b"CompanyName")]));
    put("pe", "signed.exe", &pe::tests::sign(&program));
    let equation = rtf::tests::equation_object();
    put("rtf", "equation.rtf", &rtf::tests::rtf_with("Equation.3", &equation, ""));
    put("rtf", "equation.bin", &equation);
    put("rtf", "package-auto-update.rtf", &rtf::tests::rtf_with("Package", b"\x02\x00a.pdf.exe\x00", "\\objupdate"));
    let files: &[(&str, &[u8], bool)] = &[("PO-1123.pdf.exe", b"MZ", false), ("docs/locked.js", b"x", true)];
    put("rar", "v5.rar", &rar::tests::rar5(files));
    put("rar", "v4.rar", &rar::tests::rar4(files));
    let seven = sevenz::tests::build(&[("PO.pdf.exe", b"MZ", false), ("core.dll", &pe::tests::random(3000, 2), true)]);
    let cab = cabinet::tests::build(&[("run.js", js), ("b.bin", &b"cabinet ".repeat(6000))], cab::CompressionType::MsZip);
    let tar = tar::tests::build(&[("a/run.js", js), ("b.txt", b"hello")]);
    put("sevenz", "solid.7z", &seven);
    put("cabinet", "mszip.cab", &cab);
    put("tar", "two-files.tar", &tar);
    put("tar", "two-files.tar.gz", &tar::tests::gzip(&tar));
    put("scan", "7z", &scan_seed(13, &seven));
    put("scan", "cab", &scan_seed(14, &cab));
    put("scan", "tar.gz", &scan_seed(16, &tar::tests::gzip(&tar)));
    let msi = msi::tests::build(&[("ProductName", "A"), ("C", "cmd /c")], &[(34, "D", "[C] a.exe"), (38, "", "x = 1")], &[("f1", "A~1.EXE|a b.exe")], &[("media1.cab", &cab), ("Binary.h.js", js)]);
    put("msi", "actions-and-cabinet.msi", &msi);
    put("scan", "msi", &scan_seed(11, &msi));
    put("scan", "docm", &scan_seed(0, &docm));
    put("scan", "vbaProject.xls", &scan_seed(1, &vba));
    put("scan", "zip", &scan_seed(2, &zip));
    put("scan", "js", &scan_seed(3, js));
    put("scan", "lnk", &scan_seed(7, &lnk));
    put("scan", "exe", &scan_seed(9, &program));
    put("scan", "pdf", &scan_seed(10, b"%PDF-1.7\n1 0 obj<</Type/Catalog/OpenAction<</S/JavaScript/JS(app.alert(1))>>>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n"));
}
