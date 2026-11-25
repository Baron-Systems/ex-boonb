# Baron Frappe patch: Chromium for every PDF path (no wkhtmltopdf)

Status: **prepared for review — NOT pushed, NOT merged.**

| | |
|---|---|
| Base | `Baron-Systems/frappe` `version-16+` @ `c0d0425d871958beac117dde17f16e5fa6730f83` |
| Local branch | `baron/pdf-chromium` (scratch clone), 5 commits `58ad616` … `d8b0ff9` |
| Patch file | `proposals/baron-frappe-pdf-chromium.patch` = `git diff c0d0425d..d8b0ff9` (sha256 `f2b908c570b418ab346b2d0b4cd69a5c4352348ca7c35febb6167e855a25364a`) |
| Size | 9 files, +224 / −16 (incl. tests) |
| Independent of | the version patch (16.23.0 → 16.19.0); both apply cleanly on the same base |

## Problem (verified in the source)

- `frappe.utils.pdf.get_pdf()` always calls wkhtmltopdf via pdfkit (it even shells out to `wkhtmltopdf --version` first).
- `get_print()`, `download_pdf()` and `printview` default to `"wkhtmltopdf"` when nothing is chosen.
- Only Print Formats explicitly set to `chrome` use Chromium.
- With a Chromium-only image, every other PDF path fails.
- Separately, `find_or_download_chromium_executable()` downloads Chromium at runtime when it is not found.

## Inventory of PDF call sites

| # | Call site | Route before | Route after (no wkhtmltopdf) |
|---|---|---|---|
| 1 | Print view → "PDF" (`frappe.utils.print_format.download_pdf`) | wkhtmltopdf unless the format says chrome; `download_pdf` even forced `"wkhtmltopdf"` when no generator was passed | engine resolved by `get_pdf_engine()` → Chromium |
| 2 | `frappe.get_print(as_pdf=True)` (used by #1, multi-PDF, `attach_print`) | wkhtmltopdf default | resolved → Chromium via the existing `pdf_generator` hook |
| 3 | Bulk print `download_multi_pdf` / `_download_multi_pdf` (`output=` merge) | via `get_print` | Chromium, pages appended to `output` |
| 4 | Email attachments `attach_print` → `get_print` or `get_pdf(html)` (Communication, Email Queue, Auto Repeat, Workflow Action, ERP: RFQ, Delivery Trip, Payment Request) | wkhtmltopdf | Chromium |
| 5 | `frappe/email/email_body.py` `add_pdf_attachment` → `get_pdf` | wkhtmltopdf | Chromium |
| 6 | Scheduled reports `auto_email_report.py` → `get_pdf` | wkhtmltopdf | Chromium |
| 7 | Report export `report_to_pdf` → `get_pdf` (landscape) | wkhtmltopdf | Chromium, `orientation` honoured |
| 8 | ERP Statement of Accounts `process_statement_of_accounts.py` → `get_pdf(html, {"orientation": …})` | wkhtmltopdf | Chromium, `orientation` honoured |
| 9 | ERP IRS 1099 → `get_pdf(…, output=…)` | wkhtmltopdf | Chromium, merged into `output` |
| 10 | RFQ supplier PDF (`request_for_quotation.get_pdf` → `download_pdf`) | as #1 | as #1 |
| 11 | Print Designer / "beta" print formats → WeasyPrint (`frappe.utils.weasyprint`) | WeasyPrint | **unchanged** (pure Python, no browser) |
| 12 | Print preview HTML (no PDF) | — | unchanged |

Baron ERP (`trade` @ `1e2ff9a9`) has no other PDF entry point: grep for `get_pdf(`, `attach_print(`, `download_pdf`, `pdfkit` and `wkhtmltopdf` over `erpnext/` finds only rows 4 and 8–10.

## The change

1. **`get_pdf_engine(requested=None)`** in `frappe/utils/pdf.py` picks the first match below:
   1. `pdf_engine` in site or common config, which forces the engine.
   2. The requested engine (from the caller or the Print Format).
   3. Print Settings "PDF Generator".
   4. The upstream default, `wkhtmltopdf`.

   If the result is `wkhtmltopdf` but its binary is missing, it becomes `chrome`. This is backward compatible: installs that have wkhtmltopdf behave exactly as before.
2. **`get_pdf()`** routes to the existing Chromium generator (`get_chrome_pdf`) when the engine resolves to `chrome`. It keeps the same contract:
   - it returns bytes, or appends pages to `output`;
   - it honours the `orientation`, `page-size`, margins and `password` options, which the Chromium path already supports in `Browser.prepare_options_for_pdf` and `PDFTransformer`.
3. **`get_print`, `download_pdf` and `printview`** resolve the effective engine. `download_pdf` no longer overrides the Print Format setting with `"wkhtmltopdf"`.
4. **No Chromium download at runtime.** The executable is looked up in this order:
   - `chromium_path` from config. If it is configured but missing, that is an **error**, never a download.
   - `chromium` or `chromium-browser` on PATH (the Debian package).
   - An existing bench copy.

   A download happens only if `allow_chromium_download` is explicitly set. Baron images never set it.
5. **Private images.** The Chromium path now inlines permission-checked private images, using the same `inline_private_images` that the wkhtmltopdf path uses. Before this patch, private letter heads were missing in Chromium PDFs.
6. **Tests.** `frappe/tests/test_pdf_engine.py` covers:
   - engine resolution;
   - `get_pdf` uses Chromium and never calls pdfkit when wkhtmltopdf is absent;
   - no download for a missing configured path or a missing install.

Phase 4d ran the patch on a real site (see "Fixes found by testing" and "Results" below).

## Fixes found by testing (commits 2–5)

The first version (`58ad616`) generated PDFs, but the matrix below found five real defects in the Chromium path. All five
already existed upstream; wkhtmltopdf had been hiding them.

| Commit | Defect | Fix |
|---|---|---|
| `cec119e` | No page numbers in Chromium header/footer: `clone_and_update()` is defined only by print_designer's JS | defined in `chrome_pdf_header_footer.html` (only when print_designer has not defined it): one header/footer copy per page, filling `.page`/`.frompage`/`.topage` (and `page_info_*`); test |
| `69d4853` | Body-only Chromium PDFs ignored `password` and `output` (bulk print merged nothing; password not applied) | `pdf_merge` returns or appends body-only output and encrypts when a password is given; test |
| `14b3d73` | `orientation: Landscape` ignored (always portrait). Chromium processes outlived their worker (orphans) | landscape swaps the page size; Linux: Chromium is started with `setpriv --pdeathsig TERM` so it ends with its parent; test |
| `d8b0ff9` | Letter head header hidden and footer shrunk: the template used a negative margin on `.letter-head`/`.letter-head-footer`, and screen vs print padding differed | no negative margins; body padding 0; one 1 mm `.wrapper` padding in all media |

Zombie Chromium processes in containers whose PID 1 does not reap children are prevented by the image itself: Baron
images run `tini` as PID 1 (Phase 4d template).

## Known limits and follow-ups (for review)

- **`--no-sandbox`.** Upstream launches Chromium with this flag. In Baron containers Chromium runs as the non-root `frappe` user, with `no-new-privileges` and no extra capabilities. Container hardening for PDF workers is part of the runtime phases.
- **External URLs in print HTML.** Chromium fetches them, just as wkhtmltopdf did. Requests to the site's own URL are served from disk under a path check. A policy to block external fetches (SSRF hardening) is a possible follow-up, but it would change behaviour, for example logos hosted on a CDN would stop loading.
- **Memory.** There is one Chromium process per worker process that generates PDFs. This will be measured in 4d and fed into the RAM tiers.
- **Visual differences from wkhtmltopdf.** Page breaks, header and footer spacing and fonts can differ slightly. The test matrix below checks them.

## Test plan (Phase 4d smoke test, isolated test VM only, image without wkhtmltopdf)

The smoke test runs **without internet access**, so any download attempt fails visibly. After each run, the `chromium_path` used and the absence of `<bench>/chromium/` are both asserted.

| Area | Check |
|---|---|
| Engine | `which wkhtmltopdf` is empty; `get_pdf_engine()` is `chrome`; no `<bench>/chromium` directory |
| Print / Download PDF | Sales Invoice in the Standard format and in a custom Jinja format; valid PDF; page count; text extracted |
| Bulk print | 3 invoices merged into one PDF |
| Email attachment | Send a Sales Invoice by email with "send print as PDF"; the queued attachment is a valid PDF |
| Scheduled report | Auto Email Report (PDF) runs; attachment is valid |
| Report export | `report_to_pdf` landscape; page width > height |
| Statement of Accounts | Process Statement of Accounts, portrait and landscape; one PDF per customer |
| Baron ERP reports | Baron ERP-specific doctypes/reports with print formats (expenses, installment), plus IRS 1099 output merge |
| Arabic | Arabic letter head and body text, RTL layout (`layout_direction`), mixed Arabic/Latin numbers; text extraction returns correct Arabic glyph order; fonts embedded (pypdf font list includes the Arabic font) |
| Layout | A4 / Letter / custom size, margins, page breaks in long item tables, repeated table headers |
| Header / footer | Letter head header & footer on every page, page numbers ("Page X of Y") on multi-page documents |
| Password | Encrypted PDF opens only with the password |
| Private images | Private letter head image appears |
| Regression | On an image that *does* include wkhtmltopdf (control), behaviour is unchanged |

Fonts for the image (part of 4d, not this patch): Debian `fonts-noto-core` (includes Noto Naskh Arabic / Noto Sans Arabic) and `fonts-dejavu-core`. The versions are recorded in the build manifest.

## Results (Phase 4d smoke test, test VM, offline, 2026-11-25) — deferred: the user applies the change after the project

The test-only overlay image was `baron/frappe:<hash12>` with this patch (`d8b0ff9`). The site ran with Baron ERP and
had no internet access.

| Check | Result |
|---|---|
| Engine | `chrome`; no wkhtmltopdf; `/usr/bin/chromium` (Debian 156); no `<bench>/chromium` before or after |
| Standard format, 60-item invoice | 4 pages. On every page: header, document number, "Page X of Y". Private letter-head image present |
| Custom Jinja RTL format | Arabic title and customer extracted; `NotoNaskhArabic` embedded |
| Bulk print (3 invoices) | 4 + 1 + 1 = 6 pages merged |
| Email attachment (`attach_print`) | valid PDF |
| Report export (landscape) | 842 × 596 pt |
| Page sizes | A4 596 × 842, Letter 613 × 791 |
| Password | encrypted. The wrong password fails; the right one opens it; Arabic text readable |
| Statement of Accounts | portrait: 1 PDF; landscape: 1 PDF (landscape) |
| Chromium after the jobs | 0 processes, 0 zombies (`tini` as PID 1) |
| Chromium peak memory | ~1.2 GB for one worker process |

Observation: the PDF generator logs "Attempted Unauthorized File Access" for `favicon.ico` and for the original `src`
of the private letter-head image. That image is already inlined, so it does appear in the PDF; the blocked request is
only log noise and could be suppressed in a later revision.
