# Independent CHM fixtures

`small.chm` and `multipage.chm` were compiled from owned inputs using Microsoft's HTML Help Workshop `hhc.exe`. Microsoft's [historical download page](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/microsoft-html-help-downloads) currently points to a broken download. This run retrieved the original installer from the [archived Microsoft download](https://web.archive.org/web/20200918004813id_/https://download.microsoft.com/download/0/A/9/0A939EF6-E31C-430F-A3DF-DFAE7960D564/htmlhelp.exe), extracted it with the reference 7-Zip, and ran only the compiler. No system installation or registration was performed. The original package, extracted tools / license files and hashes are retained in `archive/2026-10-22-f5/`.

`generate.py` defines all source bytes and HHP options. Each image contains a UTF-8 HTML document, a seeded random / repeated payload spanning multiple reset intervals, an empty file, and nested topic pages. The smaller fixture has 3 topics; the larger has 380, exercising multiple PMGL pages and the PMGI index. Source filenames are ASCII; Unicode filename compatibility is not established by these samples.

The generator first extracts each CHM with the reference 7-Zip and verifies every source file byte for byte. The manifest then records the complete reference output, including compiler-generated internal index files, alongside the separate source-file hashes. Runtime tests compare both the reference and new decoder with that complete manifest. Changes in compiler timestamps can change archive / internal index bytes when regenerating; committed encoded hashes are checked during tests.

Regenerate from the workspace root:

```powershell
python -B 7z2601-src/test/fixtures/chm/generate.py archive/2026-10-22-f5/tools/htmlhelp/hhc.exe 7z2601-src/test/ref/7z.exe
```

Runtime tests do not depend on HTML Help Workshop. Coverage includes ITSF v3, ITSP / PMGL / PMGI directory pages, MSCompressed LZX frames and reset groups, final frame padding and empty / internal files. Malformed directory lengths, varints, control fields, reset offsets and invalid LZX headers must fail normally. CHM has no content checksum for arbitrary stored bytes, so the tests do not claim every content bit flip is detectable. Help2 / HXS, older versions, other transform chains and larger dictionaries remain unverified.
