#!/usr/bin/env python3
"""False-positive / detection test for the NemesIIS virtual-patch patterns (patch/rules/nemesiis_patterns.tsv).
Mirrors NemesIISGuard.Classify() and the URL Rewrite rules. Exploit-shaped samples are SYNTHETIC and NON-FUNCTIONAL:
they carry the request *shape* (cookieless token, triple dots, smart quotes, U+2028, WinSxS) but no injected code.
Exit code 0 only if every legit URL passes and every synthetic shape is caught."""
import os, re, sys, itertools
HERE = os.path.dirname(os.path.abspath(__file__))
TSV = os.path.join(HERE, "..", "patch", "rules", "nemesiis_patterns.tsv")
pats = {}
for line in open(TSV, encoding="utf-8"):
    if line.startswith("#") or not line.strip(): continue
    rid, scope, rx = line.rstrip("\n").split("\t")
    pats[rid] = (scope, re.compile(rx, re.I))
DENY_SEQ = ["...", "(X(", "(S(", "(A(", "(F("]   # IIS denyUrlSequences (Layer 1), matched case-insensitively by IIS

def classify(raw, allow_nonascii=False, allow_cookieless=False):
    path = raw.split("?", 1)[0]
    order = ["cookieless_token", "triple_dot_segment", "dangerous_unicode", "winsxs_path", "nonascii_path"]
    for rid in order:
        if rid == "nonascii_path" and allow_nonascii: continue
        if rid == "cookieless_token" and allow_cookieless: continue
        scope, rx = pats[rid]
        if rx.search(path if scope == "path" else raw): return rid
    return None

def deny_seq(raw):
    p = raw.split("?", 1)[0].lower()
    return next((s for s in DENY_SEQ if s.lower() in p), None)

# ---------- 200+ legitimate ASP.NET / IIS URL patterns ----------
legit = """/ /default.aspx /Default.aspx /index.html /index.htm /home /Home/Index /Home/About /Home/Contact /about-us /contact
/login.aspx /Account/Login /Account/Login?ReturnUrl=%2fadmin%2fdefault.aspx /Account/Logout /Account/Register /Account/Manage
/Account/ForgotPassword /Account/ResetPassword?code=abc123&userId=42 /signin-oidc /signout-callback-oidc /logout.aspx
/WebResource.axd?d=pynGkmcFUV13He1Qd6_TZM1&t=638000000000000000 /ScriptResource.axd?d=x2nkrMJGXkMELz33nwnakA&t=ffffffff
/Telerik.Web.UI.WebResource.axd?_TSM_HiddenField_=RadScriptManager1_TSM /trace.axd /elmah.axd /Reserved.ReportViewerWebControl.axd?OpType=Resource
/api/values /api/values/5 /api/v1/users?page=2&pageSize=50 /api/v2/orders/12345/items /api/products?sort=price,desc&filter=category:shoes
/odata/Products?$filter=Price%20gt%2010&$top=20 /odata/Customers('ALFKI') /odata/$metadata /api/search?q=caf%C3%A9
/api/search?q=%E4%B8%AD%E6%96%87 /search?q=r%C3%A9sum%C3%A9&lang=fr /search.aspx?q=hello+world /search?q=%22exact+phrase%22
/search?q=O%27Brien /search?q=1%2B1%3D2 /api/geo?lat=41.88&lon=-87.63 /api/time?tz=America%2FChicago
/Content/site.css /Content/bootstrap.min.css /Content/themes/base/jquery-ui.css /Scripts/jquery-3.7.1.min.js /Scripts/modernizr-2.8.3.js
/Scripts/bootstrap.bundle.min.js /bundles/jquery?v=FVs3ACwOLIVInrAl5sdzR2jrCDmVOWFbZMY6g6Q0ulE1 /bundles/modernizr?v=inCVuEFe6J4Q07A0AcRsbJic
/Content/css?v=WMr-pvK-ldSbNXHT-cT0d9QF2pqi7sqz_4MtKl04wlw1 /favicon.ico /robots.txt /sitemap.xml /sitemap_index.xml /humans.txt
/.well-known/security.txt /.well-known/acme-challenge/Zm9vYmFyYmF6 /.well-known/openid-configuration /apple-touch-icon.png /manifest.json
/images/logo.png /images/banner-2026.jpg /img/products/12345/thumb_200x200.webp /media/uploads/2026/12/report-final_v2.pdf /downloads/setup-1.2.3.msi
/fonts/roboto-v30-latin-regular.woff2 /assets/app.3f9a2c.js /assets/vendor.chunk.js.map /static/js/main.8c1f2b.js /dist/styles.min.css
/admin/ /admin/default.aspx /admin/users.aspx?id=7 /admin/settings/general /dashboard /dashboard/reports/sales?from=2026-01-01&to=2026-12-31
/reports/ViewReport.aspx?ReportPath=%2fFinance%2fQ4+Summary /ReportServer/Pages/ReportViewer.aspx?%2fSales%2fMonthly&rs:Command=Render
/Reports/browse/ /owa/ /owa/auth/logon.aspx?replaceCurrent=1&url=https%3a%2f%2fmail.example.com%2fowa%2f /ecp/ /Microsoft-Server-ActiveSync?Cmd=Sync
/EWS/Exchange.asmx /autodiscover/autodiscover.xml /rpc/rpcproxy.dll /_layouts/15/start.aspx /_layouts/15/viewlsts.aspx /_api/web/lists
/sites/hr/Shared%20Documents/Forms/AllItems.aspx /sites/hr/Shared%20Documents/Policy%20Manual.docx /_vti_bin/lists.asmx /_catalogs/masterpage/seattle.master
/Services/OrderService.svc /Services/OrderService.svc?wsdl /Services/OrderService.svc/json/GetOrder?id=5 /WebService.asmx /WebService.asmx?op=HelloWorld
/handler.ashx?file=report.pdf /ImageHandler.ashx?w=300&h=200&id=88 /Download.ashx?id=a1b2c3d4 /signalr/negotiate?clientProtocol=2.1 /signalr/hubs
/hubs/chat?id=abc /api/health /health /healthz /ping /status /metrics /swagger /swagger/index.html /swagger/v1/swagger.json
/help /Help/Api/GET-api-values /Error /Error/NotFound /Error.aspx?aspxerrorpath=/missing.aspx /404.html /500.aspx
/products /products/shoes /products/shoes/running/mens /products/12345 /products/12345/reviews?page=3 /product.aspx?id=12345&color=red
/category/electronics/laptops?brand=dell&price=500-1000 /cart /cart/add?sku=ABC-123&qty=2 /checkout /checkout/payment /checkout/confirm?order=987
/blog /blog/2026/12/14/hello-world /blog/tag/asp-net /blog/category/security/page/2 /news/2026-12-14-nemesiis-update /posts/how-to-use-c%23-generics
/docs/v1.2/getting-started /docs/api/reference#section-2 /wiki/Main_Page /wiki/Special:Search?search=iis /faq /terms /privacy /cookies /accessibility
/en-us/ /en-us/products /fr-fr/produits /de-de/produkte /es-mx/inicio /zh-cn/ /ja-jp/ /locale/set?culture=fr-FR&returnUrl=%2F
/user/profile /user/profile/edit /users/42/avatar.png /u/jsmith /team/members?role=admin /settings/notifications /preferences?theme=dark
/files/Q4%20Report%20(final).xlsx /files/Budget%20(2).xlsx /files/photo%20(1).jpg /docs/Meeting%20Notes%20-%20Dec.docx /share/My%20File%20%5Bdraft%5D.txt
/calendar?date=2026-12-14&view=week /events/2026/12 /tickets/INC-12345 /issues?state=open&labels=bug,high /jobs/apply?jobId=77&source=linkedin
/umbraco/ /umbraco/backoffice/ /sitecore/login /sitecore/shell/Applications/Content%20Editor.aspx /DesktopModules/Admin/Security/
/Portals/0/Images/logo.png /App_Themes/Default/style.css /aspnet_client/system_web/4_0_30319/ /Views/Shared/_Layout.cshtml
/Home/Index/5 /Orders/Details/1001 /Orders/Edit/1001 /Orders/Delete/1001 /Customers/Search?name=Smith&city=Chicago
/feed /feed.xml /rss /atom.xml /api/feed?format=json /oauth/authorize?client_id=abc&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&response_type=code&state=xyz
/oauth/token /connect/token /connect/authorize?scope=openid%20profile /saml2/acs /adfs/ls/?wa=wsignin1.0 /adfs/services/trust/mex
/api/files/upload /api/files/download/abc.zip /api/export?format=csv&fields=id,name,email /api/import/status/42 /api/batch
/print.aspx?id=55&copies=2 /preview.aspx?doc=handbook.pdf#page=4 /viewer.aspx?file=%2Fdocs%2Fspec.pdf /map?q=Springfield%2C+IL
/redirect?url=https%3A%2F%2Fexample.org%2Fpage /go/promo-2026 /r/abc123 /s/xyz /l/landing-page?utm_source=email&utm_medium=newsletter&utm_campaign=dec
/v1.0/me/messages /graphql /graphql?query=%7Busers%7Bid%7D%7D /api/v1.2.3/info /download/app-v1.2.3.zip /releases/3.0.0-beta.1
/a/b/c/d/e/f/g/h/i/j/k/default.aspx /very/long/path/segment/that/goes/on/and/on/for/a/while/page.aspx /x?y=..%2F..%2Fnot-a-path-just-text
/search?q=hello...world /search?q=wait... /api/notes?text=to+be+continued...
/Content/fonts/glyphicons-halflings-regular.woff /lib/jquery-validation/dist/jquery.validate.min.js /css/site.min.css?v=pAGv4ietcJNk
/home/index?id=1&name=test&flag=true /api/items?ids=1,2,3&expand=details /api/items?ids%5B%5D=1&ids%5B%5D=2 /api/report?range=2026-12-01..2026-12-14
/mapi/emsmdb/?MailboxId=0a1b2c3d-1111-2222-3333-444455556666@contoso.com /mapi/nspi/?MailboxId=0a1b2c3d@contoso.com /owa/auth/15.2.1544/themes/resources/favicon.ico
/owa/service.svc?action=GetFolder&EP=1&ID=-34&AC=1 /owa/calendar/jsmith@contoso.com/Calendar/calendar.html /owa/#path=/mail/inbox /owa/projection.aspx
/ecp/default.aspx /ecp/PersonalSettings/HomePage.aspx?showhelp=false /ecp/DDI/DDIService.svc/GetList?schema=MailboxService /PowerShell/?serializationLevel=Full;ExchClientVer=15.2.1544.4
/OAB/0a1b2c3d-1111-2222-3333-444455556666/oab.xml /rpc/rpcproxy.dll?mail.contoso.com:6001 /Autodiscover/Autodiscover.xml /EWS/mrsproxy.svc /owa/auth/logon.aspx?url=https%3a%2f%2fmail.contoso.com%2fowa%2f&reason=0
/_layouts/15/download.aspx?SourceUrl=%2Fsites%2Fhr%2FShared%20Documents%2FPolicy.docx /_layouts/15/WopiFrame.aspx?sourcedoc={guid}&action=default /_vti_bin/client.svc/ProcessQuery /sites/hr/_api/web/GetFolderByServerRelativeUrl('Shared%20Documents')/Files
/certsrv/ /certsrv/certfnsh.asp /RDWeb/Pages/en-US/login.aspx /RDWeb/Feed/webfeed.aspx /ClientWebService/client.asmx /SimpleAuthWebService/SimpleAuth.asmx
/Session/KeepAlive /Session/Timeout?redirect=1 /api/session/refresh /keepalive.aspx /heartbeat"""
legit = [u for u in legit.split() if u]
# 'strict' set: things the non-ASCII-in-path rule is EXPECTED to flag (international slugs). Reported separately.
intl_paths = ["/sites/hr/Shared%20Documents/R%C3%A9sum%C3%A9.docx", "/fr-fr/caf%C3%A9", "/de-de/stra%C3%9Fe", "/ja-jp/%E6%97%A5%E6%9C%AC", "/blog/na%C3%AFve-approach", "/es/a%C3%B1o-nuevo", "/zh/%E4%B8%AD%E6%96%87/page.aspx"]

# ---------- synthetic, non-functional exploit SHAPES ----------
CL = "/(X(1))"
shapes = [
    CL + "/default.aspx", "/(S(abcdefghijklmno))/default.aspx", "/(A(xyz))/page.aspx?x=1", "/app/(F(token))/login.aspx",
    "/a" * 20 + "/.../.../.../x.aspx", "/foo/.../bar.aspx", "/foo/%2e%2e%2e/bar.aspx", "/foo\\...\\bar.aspx",
    "/page.aspx%E2%80%9Dtest", "/page.aspx%E2%80%A8test", "/page.aspx?x=%E2%80%A8", "/page.aspx%EF%BC%82x", "/p\u201dx.aspx", "/p\u2028x.aspx",
    "/Windows/WinSxS/x/default.aspx", "/x/aspnet_webadmin_b03f5f7f11d50a3a/default.aspx",
    CL + "/" + "A" * 200 + "/.../WinSxS/x/default.aspx%E2%80%9D%E2%80%A8PADDING",
    "/x.aspx%C2%A0nbsp", "/x\u00e9.aspx",
]
fails = 0
fp = [(u, classify(u)) for u in legit if classify(u)]
fp_seq = [(u, deny_seq(u)) for u in legit if deny_seq(u)]
miss = [s for s in shapes if not classify(s)]
miss_seq = [s for s in shapes if ("(" in s and s.startswith("/(")) and not deny_seq(s)]
intl_hits = [u for u in intl_paths if classify(u)]
intl_relaxed = [u for u in intl_paths if classify(u, allow_nonascii=True)]
print(f"legit URLs tested: {len(legit)} | URL-Rewrite/module false positives: {len(fp)} | request-filtering false positives: {len(fp_seq)}")
for u, r in fp: print("  FP", r, u)
for u, r in fp_seq: print("  FP-seq", r, u)
print(f"synthetic shapes tested: {len(shapes)} | missed: {len(miss)}")
for s in miss: print("  MISS", s[:120])
print(f"international (non-ASCII) paths: {len(intl_hits)}/{len(intl_paths)} blocked in strict mode (expected), {len(intl_relaxed)} blocked with -AllowNonAsciiPath (expected 0)")
ok = not fp and not fp_seq and not miss and len(intl_relaxed) == 0 and len(legit) >= 200
print("RESULT:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
