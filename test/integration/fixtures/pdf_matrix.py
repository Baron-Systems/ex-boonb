"""Phase 4d PDF matrix — runs INSIDE a test image derived from baron/frappe:<hash12> with the separate PDF patch applied,
on a network WITHOUT internet access. Prints one JSON object with every check. Usage: python pdf_matrix.py <site>."""
import base64
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unicodedata

import frappe

site = sys.argv[1]
frappe.init(site, sites_path=".")
frappe.connect()
frappe.set_user("Administrator")

from pypdf import PdfReader, PdfWriter  # noqa: E402

from frappe.desk.page.setup_wizard.setup_wizard import parse_args, process_setup_stages, sanitize_input  # noqa: E402
from frappe.utils.pdf import get_pdf, get_pdf_engine  # noqa: E402

R = {}
norm = lambda t: unicodedata.normalize("NFKC", t or "")  # PDFs store Arabic as presentation forms


def text_of(pdf, password=None):
    r = PdfReader(io.BytesIO(pdf))
    if password:
        r.decrypt(password)
    return r, [norm(p.extract_text()) for p in r.pages]


def fonts_of(r):
    out = set()
    for p in r.pages:
        for f in ((p.get("/Resources") or {}).get("/Font") or {}).values():
            out.add(str(f.get_object().get("/BaseFont")).split("+")[-1])
    return sorted(out)


def has_image(page):
    xo = (page.get("/Resources") or {}).get("/XObject") or {}
    return any(v.get_object().get("/Subtype") == "/Image" for v in xo.values())


def arabic(t, word):
    return word in t or word[::-1] in t


# ---- engine: Chromium only, no wkhtmltopdf, no download
R["engine"] = get_pdf_engine("wkhtmltopdf")
R["wkhtmltopdf"] = shutil.which("wkhtmltopdf")
R["chromium"] = shutil.which("chromium")
R["benchChromiumDir"] = os.path.exists(os.path.join("..", "chromium"))

# ---- ERP company (setup stages directly: the site is already marked set up after new-site)
if not frappe.db.exists("Company", "Baron Test"):
    from erpnext.setup.setup_wizard.setup_wizard import get_setup_stages

    kw = parse_args(sanitize_input({
        "language": "English", "country": "Saudi Arabia", "timezone": "Asia/Riyadh", "currency": "SAR", "full_name": "PDF Admin",
        "email": "admin@example.com", "password": "Pdf-Pass-1", "company_name": "Baron Test", "company_abbr": "BT", "chart_of_accounts": "Standard",
        "fy_start_date": "2026-01-01", "fy_end_date": "2026-12-31", "setup_demo": 0}))
    process_setup_stages(get_setup_stages(kw), kw)
    frappe.db.commit()
R["company"] = bool(frappe.db.exists("Company", "Baron Test"))

# ---- private image + Arabic letter head with header, footer and page numbers
png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAIAAABLbSncAAAAEklEQVR4nGNgYGD4z8DAwMDAAAAPAAHnB2ufAAAAAElFTkSuQmCC")
f = frappe.get_doc({"doctype": "File", "file_name": "baron-logo.png", "is_private": 1, "content": png}).insert()
R["privateImageUrl"] = f.file_url
lh_name = "Baron Arabic"
if not frappe.db.exists("Letter Head", lh_name):
    frappe.get_doc({
        "doctype": "Letter Head", "letter_head_name": lh_name, "source": "HTML", "footer_source": "HTML", "is_default": 1,
        "content": '<div dir="rtl" style="text-align:center"><img src="%s" style="height:24px"> شركة بارون للأنظمة — Baron Systems</div>' % f.file_url,
        "footer": '<div style="text-align:center;font-size:9px">Page <span class="page"></span> of <span class="topage"></span> — صفحة</div>',
    }).insert()
# set explicitly: the letter head controller may default the source to Image
frappe.db.set_value("Letter Head", lh_name, {"source": "HTML", "footer_source": "HTML", "is_default": 1})
frappe.db.commit()

# ---- documents
cust = frappe.db.get_value("Customer", {"customer_name": "مؤسسة النور التجارية"}) or frappe.get_doc(
    {"doctype": "Customer", "customer_name": "مؤسسة النور التجارية", "customer_type": "Company"}).insert().name
if not frappe.db.exists("Item", "ITEM-AR-1"):
    frappe.get_doc({"doctype": "Item", "item_code": "ITEM-AR-1", "item_name": "صنف تجريبي عربي", "item_group": "Products", "stock_uom": "Nos",
                    "is_stock_item": 0}).insert()
invoices = []
for n in (60, 2, 3):
    si = frappe.get_doc({"doctype": "Sales Invoice", "customer": cust, "company": "Baron Test", "due_date": "2026-12-31",
                         "items": [{"item_code": "ITEM-AR-1", "qty": i + 1, "rate": 100 + i} for i in range(n)]})
    si.insert()
    si.submit()
    invoices.append(si.name)
frappe.db.commit()

# ---- custom Jinja print format, RTL
pf = "Baron Arabic Invoice"
if not frappe.db.exists("Print Format", pf):
    frappe.get_doc({
        "doctype": "Print Format", "name": pf, "doc_type": "Sales Invoice", "module": "Accounts", "print_format_type": "Jinja", "custom_format": 1,
        "standard": "No",
        "html": '<div dir="rtl" style="font-family:\'Noto Naskh Arabic\'"><h2>فاتورة ضريبية {{ doc.name }}</h2><p>العميل: {{ doc.customer_name }}</p>'
                "<table>{% for i in doc.items %}<tr><td>{{ i.idx }}</td><td>{{ i.item_name }}</td><td>{{ i.amount }}</td></tr>{% endfor %}</table>"
                "<p>الإجمالي: {{ doc.grand_total }} ر.س</p></div>",
    }).insert()
frappe.db.commit()

mem = {"peakKb": 0}
stop = []


def sample():
    while not stop:
        try:
            out = subprocess.run(["ps", "-C", "chromium", "-o", "rss="], capture_output=True, text=True).stdout.split()
            mem["peakKb"] = max(mem["peakKb"], sum(int(x) for x in out))
        except Exception:
            pass
        time.sleep(0.2)


t = threading.Thread(target=sample, daemon=True)
t.start()

# 1. print view / standard format (letter head default)
pdf = frappe.get_print("Sales Invoice", invoices[0], "Standard", as_pdf=True, letterhead=lh_name)
r, pages = text_of(pdf)
R["standard"] = {"pages": len(r.pages), "valid": pdf[:5] == b"%PDF-", "itemOnPage1": "ITEM-AR-1" in pages[0],
                 "docNumberEveryPage": all(invoices[0] in p for p in pages),
                 "headerEveryPage": all("Baron Systems" in p for p in pages),
                 "pageNumbers": all(("Page %d of %d" % (i + 1, len(pages))) in p for i, p in enumerate(pages)),
                 "privateImageOnPage1": has_image(r.pages[0]), "fonts": fonts_of(r)}

# 2. custom Jinja Arabic RTL format
pdf = frappe.get_print("Sales Invoice", invoices[0], pf, as_pdf=True, letterhead=lh_name)
r, pages = text_of(pdf)
R["jinjaArabic"] = {"pages": len(r.pages), "title": arabic(pages[0], "فاتورة"), "customer": arabic(pages[0], "النور"),
                    "arabicFont": any("Arabic" in x for x in fonts_of(r)), "rtlFontsEmbedded": fonts_of(r)}

# 3. bulk print: 3 invoices merged into one PDF (output= path used by download_multi_pdf)
w = PdfWriter()
counts = []
for name in invoices:
    before = len(w.pages)
    frappe.get_print("Sales Invoice", name, "Standard", as_pdf=True, output=w, letterhead=lh_name)
    counts.append(len(w.pages) - before)
buf = io.BytesIO()
w.write(buf)
R["bulk"] = {"perInvoice": counts, "merged": len(PdfReader(io.BytesIO(buf.getvalue())).pages)}

# 4. email attachment path
att = frappe.attach_print("Sales Invoice", invoices[1], print_format="Standard")
R["emailAttachment"] = {"name": att.get("fname"), "valid": (att.get("fcontent") or b"")[:5] == b"%PDF-"}

# 5. report export (landscape)
pdf = get_pdf("<html><body><h3>تقرير</h3><table>" + "".join("<tr><td>%d</td></tr>" % i for i in range(30)) + "</table></body></html>",
              {"orientation": "Landscape"})
box = PdfReader(io.BytesIO(pdf)).pages[0].mediabox
R["landscape"] = {"width": float(box.width), "height": float(box.height), "ok": float(box.width) > float(box.height)}

# 6. page sizes
sizes = {}
for size in ("A4", "Letter"):
    box = PdfReader(io.BytesIO(get_pdf("<p>size</p>", {"page-size": size}))).pages[0].mediabox
    sizes[size] = [round(float(box.width)), round(float(box.height))]
R["pageSizes"] = sizes

# 7. password-protected PDF
pdf = get_pdf("<html dir='rtl'><body><p>سري — confidential</p></body></html>", {"password": "Baron-Secret-1"})
rr = PdfReader(io.BytesIO(pdf))
R["password"] = {"encrypted": rr.is_encrypted, "wrong": int(rr.decrypt("wrong")), "right": int(rr.decrypt("Baron-Secret-1")),
                 "text": arabic(norm(rr.pages[0].extract_text()), "سري")}

# 8. Statement of Accounts (ERP) — portrait and landscape
soa = {}
try:
    from erpnext.accounts.doctype.process_statement_of_accounts.process_statement_of_accounts import get_report_pdf

    for orient in ("Portrait", "Landscape"):
        doc = frappe.get_doc({
            "doctype": "Process Statement Of Accounts", "company": "Baron Test", "report": "General Ledger", "from_date": "2026-01-01",
            "to_date": "2026-12-31", "posting_date": "2026-12-31", "orientation": orient, "customers": [{"customer": cust}],
            "letter_head": lh_name, "currency": "SAR"})
        doc.insert(ignore_permissions=True, set_name="Baron SOA %s %s" % (orient, frappe.generate_hash(length=6)))
        out = get_report_pdf(doc, consolidated=False)
        pdfs = list(out.values()) if isinstance(out, dict) else [out]
        b = PdfReader(io.BytesIO(pdfs[0])).pages[0].mediabox if pdfs and pdfs[0] else None
        soa[orient] = {"pdfs": len([p for p in pdfs if p]), "landscape": bool(b and float(b.width) > float(b.height))}
except Exception as e:  # recorded, not hidden
    soa["error"] = "%s: %s" % (type(e).__name__, str(e)[:300])
R["statementOfAccounts"] = soa

stop.append(1)
t.join(timeout=2)
R["chromiumPeakRssMb"] = round(mem["peakKb"] / 1024)
R["unauthorizedFileAccessLogs"] = frappe.db.count("Error Log", {"method": ["like", "%Unauthorized File Access%"]})
R["unauthorizedFileAccessSamples"] = sorted(set(
    " ".join((e.error or "").split())[:240] for e in frappe.get_all("Error Log", filters={"method": ["like", "%Unauthorized File Access%"]}, fields=["error"], limit=200)))[:10]
R["benchChromiumDirAfter"] = os.path.exists(os.path.join("..", "chromium"))
print("@@PDF@@" + json.dumps(R, ensure_ascii=False))
