// NemesIISGuard.cs - EXPERIMENTAL blocking IHttpModule for production IIS servers that cannot be patched yet.
// Community stopgap for NemesIIS (CVE-2026-142748). NOT a replacement for Microsoft's Dec 8, 2026 .NET update.
// Blocks (404) requests whose RAW URL matches published NemesIIS request shapes, at BeginRequest - before page
// compilation. Same patterns as patch/rules/nemesiis_patterns.tsv. Logs a one-line Application event (source "ASP.NET 4.0.30319.0"
// is not used; it writes to a text log so no event-source registration or admin rights are needed at runtime).
// Settings (appSettings, all optional):
//   NemesIISGuard.Mode          = "block" (default) | "log"     (log = detect only, nothing blocked)
//   NemesIISGuard.AllowNonAscii = "false" (default) | "true"    (true = skip the non-ASCII-in-path rule)
//   NemesIISGuard.AllowCookieless = "false" (default) | "true"
//   NemesIISGuard.LogPath       = "" (default: no file log)
// Limits: a managed module only sees requests that enter the managed pipeline; register it with
// runAllManagedModulesForAllRequests or preCondition="" so static/native handlers are covered too. Native Request
// Filtering / URL Rewrite (Apply-NemesIISMitigation.ps1) stop requests even earlier and should be used as well.
using System;
using System.Configuration;
using System.IO;
using System.Text.RegularExpressions;
using System.Web;

namespace NemesIISKit
{
    public sealed class NemesIISGuard : IHttpModule
    {
        const RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;
        static readonly Regex Cookieless = new Regex(@"/\([A-Za-z]\([^)/]*\)\)", O);
        static readonly Regex TripleDot = new Regex(@"(^|[/\\])(\.|%2e){3,}([/\\?]|$)", O);
        static readonly Regex DangerousUnicode = new Regex(@"%e2%80%a8|%e2%80%a9|%e2%80%9c|%e2%80%9d|%ef%bc%82|\u2028|\u2029|\u201c|\u201d|\uff02", O);
        static readonly Regex WinSxS = new Regex(@"winsxs|aspnet_webadmin", O);
        static readonly Regex NonAscii = new Regex(@"%[89a-f][0-9a-f]|[^\x00-\x7f]", O);
        static readonly object Gate = new object();

        static string S(string k, string d) { string v = ConfigurationManager.AppSettings[k]; return string.IsNullOrEmpty(v) ? d : v; }

        public void Init(HttpApplication app) { app.BeginRequest += OnBegin; }
        public void Dispose() { }

        /// <summary>Returns the matched rule id, or null when the URL looks clean. Public and static so it can be unit-tested.</summary>
        public static string Classify(string rawUrl, bool allowNonAscii, bool allowCookieless)
        {
            if (string.IsNullOrEmpty(rawUrl)) return null;
            int q = rawUrl.IndexOf('?');
            string path = q >= 0 ? rawUrl.Substring(0, q) : rawUrl;
            if (!allowCookieless && Cookieless.IsMatch(rawUrl)) return "cookieless_token";
            if (TripleDot.IsMatch(path)) return "triple_dot_segment";
            if (DangerousUnicode.IsMatch(rawUrl)) return "dangerous_unicode";
            if (WinSxS.IsMatch(path)) return "winsxs_path";
            if (!allowNonAscii && NonAscii.IsMatch(path)) return "nonascii_path";
            return null;
        }

        static void OnBegin(object sender, EventArgs e)
        {
            HttpApplication app = (HttpApplication)sender;
            HttpRequest r = app.Context.Request;
            string raw = r.ServerVariables["UNENCODED_URL"];
            if (string.IsNullOrEmpty(raw)) raw = r.RawUrl;
            bool allowCookieless = S("NemesIISGuard.AllowCookieless", "false") == "true";
            string hit = Classify(raw, S("NemesIISGuard.AllowNonAscii", "false") == "true", allowCookieless);
            // The ASP.NET ISAPI filter strips /(X(..))/ tokens from the URL before modules run and forwards the token in the
            // AspFilterSessionId header (confirmed in CI on Windows Server 2022/2025), so check that header too.
            if (hit == null && !allowCookieless && !string.IsNullOrEmpty(r.Headers["AspFilterSessionId"])) hit = "cookieless_header";
            if (hit == null) return;
            string log = S("NemesIISGuard.LogPath", "");
            if (log.Length > 0)
            {
                try
                {
                    string line = DateTime.UtcNow.ToString("o") + "\t" + hit + "\t" + r.UserHostAddress + "\t" + (raw.Length > 512 ? raw.Substring(0, 512) : raw).Replace("\t", " ") + Environment.NewLine;
                    lock (Gate) { File.AppendAllText(log, line); }
                }
                catch (Exception) { /* never let logging break request handling */ }
            }
            if (S("NemesIISGuard.Mode", "block") != "block") return;
            app.Context.Response.StatusCode = 404;
            app.Context.Response.SuppressContent = true;
            app.CompleteRequest();
        }
    }
}
