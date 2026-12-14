// NemesIISTrap.cs - defensive IHttpModule for an ISOLATED NemesIIS decoy (honeypot) server.
// Kit: NemesIIS countermeasure kit (Researchy, 2026-12-14). Defensive use only.
// What it does (runs at BeginRequest, BEFORE any page is compiled or any handler runs):
//   1. Logs every request whose raw URL matches published NemesIIS shapes (Huntress / Searchlight / Microsoft / CISA).
//   2. Ends those requests with 404 so no page compilation happens (decoy stays safe even if a patch is missing).
//   3. Optional "fake win": if the decoded URL asks for machine-key material (machineKey / AutoGenKeys / ValidationKeyInternal),
//      returns a FAKE web.config fragment containing the deployment's CANARY machine key, so a key thief walks away with a tagged key.
//   4. Canary tripwires: (a) any .ASPXAUTH cookie that decrypts with the canary key = forged with the stolen key (the decoy never
//      issues login tickets); FormsAuthentication.Decrypt parses a fixed ticket format, not BinaryFormatter. (b) any __VIEWSTATE /
//      __EVENTVALIDATION posted to the decoy (which never emits ViewState) is logged and dropped WITHOUT being deserialized.
// It never connects anywhere, never executes request content, and never attacks the sender. Logs are JSON lines.
// Build: csc /target:library /r:System.Web.dll NemesIISTrap.cs  -> put NemesIISTrap.dll in the decoy site's bin\ folder.
using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Web;
using System.Web.Security;

namespace NemesIISKit
{
    public sealed class NemesIISTrap : IHttpModule
    {
        static readonly Regex Shape = new Regex(
            @"(/\.\.\.){3,}|WinSxS|aspnet_webadmin_b03f5f7f11d50a3a|Shared[+\s]Sub[+\s]New|Sub[+\s]R\(__ctrl\)|%E2%80%A8|%E2%80%9D|%EF%BC%82|\u2028|\u201D|\uFF02|\(X\(",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        static readonly Regex KeyTheft = new Regex(@"machineKey|validationKey|decryptionKey|AutoGenKey|ValidationKeyInternal|DecryptionKeyInternal",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        static readonly Regex Ua = new Regex(@"nemesiis-cve-2026-142748-poc|^artex-enrich/|^norma/", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        static readonly object LogLock = new object();

        static string Setting(string k, string d) { var v = System.Configuration.ConfigurationManager.AppSettings[k]; return string.IsNullOrEmpty(v) ? d : v; }
        static string LogPath { get { return Setting("NemesIISTrap.LogPath", @"C:\TrapLogs\nemesiis-trap.jsonl"); } }
        static string CanaryId { get { return Setting("NemesIISTrap.CanaryId", "unset"); } }
        static bool FakeWin { get { return Setting("NemesIISTrap.FakeWin", "true") == "true"; } }

        public void Init(HttpApplication app) { app.BeginRequest += OnBegin; }
        public void Dispose() { }

        static string J(string s) { return s == null ? "" : s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "\\r").Replace("\n", "\\n"); }

        static void Log(HttpContext c, string kind, string raw, string note)
        {
            var r = c.Request;
            string line = "{\"time\":\"" + DateTime.UtcNow.ToString("o") + "\",\"kind\":\"" + kind + "\",\"src_ip\":\"" + J(r.UserHostAddress) +
                "\",\"xff\":\"" + J(r.Headers["X-Forwarded-For"]) + "\",\"method\":\"" + J(r.HttpMethod) + "\",\"raw_url\":\"" + J(raw) +
                "\",\"user_agent\":\"" + J(r.UserAgent) + "\",\"canary_id\":\"" + J(CanaryId) + "\",\"note\":\"" + J(note) + "\"}";
            lock (LogLock) { File.AppendAllText(LogPath, line + Environment.NewLine, Encoding.UTF8); }
        }

        static void OnBegin(object sender, EventArgs e)
        {
            var app = (HttpApplication)sender; var c = app.Context; var r = c.Request;
            string raw = r.ServerVariables["UNENCODED_URL"] ?? r.RawUrl ?? "";
            string decoded; try { decoded = HttpUtility.UrlDecode(raw); } catch { decoded = raw; }

            // Canary tripwire (a): forged forms-auth ticket
            var auth = r.Cookies[FormsAuthentication.FormsCookieName];
            if (auth != null && !string.IsNullOrEmpty(auth.Value))
            {
                FormsAuthenticationTicket t = null;
                try { t = FormsAuthentication.Decrypt(auth.Value); } catch { }
                if (t != null) { Log(c, "canary_auth_cookie", raw, "Valid ticket under CANARY key; user=" + t.Name + "; key was stolen from this decoy"); End(app, 404); return; }
            }
            // Canary tripwire (b): ViewState posted to a decoy that never emits it (never deserialized)
            if (r.HttpMethod == "POST" && (r.Form["__VIEWSTATE"] != null || r.Form["__EVENTVALIDATION"] != null))
            { Log(c, "canary_viewstate", raw, "ViewState posted to decoy; length=" + (r.Form["__VIEWSTATE"] ?? "").Length); End(app, 404); return; }

            bool shape = Shape.IsMatch(raw) || Shape.IsMatch(decoded) || raw.Length > 250;
            bool ua = r.UserAgent != null && Ua.IsMatch(r.UserAgent);
            if (!shape && !ua) return;

            if (shape && FakeWin && KeyTheft.IsMatch(decoded))
            {
                Log(c, "fake_win_served", raw, "machine-key theft attempt answered with canary key");
                c.Response.StatusCode = 200; c.Response.ContentType = "text/plain";
                c.Response.Write(Setting("NemesIISTrap.FakeWinBody", "<machineKey validationKey=\"CANARY-NOT-CONFIGURED\" decryptionKey=\"CANARY-NOT-CONFIGURED\" />"));
                app.CompleteRequest(); return;
            }
            Log(c, ua && !shape ? "scanner_ua" : "exploit_shape", raw, "");
            End(app, 404);
        }

        static void End(HttpApplication app, int code) { app.Context.Response.StatusCode = code; app.Context.Response.SuppressContent = true; app.CompleteRequest(); }
    }
}
