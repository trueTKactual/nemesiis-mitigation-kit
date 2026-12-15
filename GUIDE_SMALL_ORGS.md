# Is our Windows web server safe from "NemesIIS"? A one-page guide

For schools, clinics, town offices and small businesses with no IT staff. Dec 14, 2026. This is a **community guide**. Our request is that you test the patch, check that it's useful and meets your needs, then use it. Check it first. If you don't like it, don't use it. If you need it, there you go. It is a **stopgap, not a replacement** for Microsoft's update or for expert help.

## What is it?
NemesIIS is a serious security hole in Microsoft's web server software (IIS with ASP.NET). Criminals are using it right now to break in, steal passwords and lock files with ransomware. It can happen in seconds.

## Could we be affected?
You might be if **any** of these is true:
- You have a Windows **server** that runs a website, an online portal, Outlook on the web (Exchange), SharePoint, or a vendor's web page for a phone system, cameras, or records.
- Someone outside your building can reach that server over the internet.
- The server missed the December 8 and December 10, 2026 updates, or got them but **was not restarted**.
If you don't know, ask the company that set up your server. Send them this page.

## Signs you may already have been hit
- Files that end in **.sorry** or **.rox**, or new files named **README.md**, **RECOVERY INFORMATION.txt** or **rox.txt**.
- Websites or Outlook on the web stop working, or new pages show up on your website that nobody made.
- New user accounts or new "scheduled tasks" on the server that nobody made.
To check, have someone run our read-only checker: `response\Hunt-NemesIISCompromise.ps1`. It changes nothing. It makes a report you can share with a helper.

## What to install
The easy way: on the server, open **Windows Update**, install **everything**, and then **restart the server**. Restarting is required. Without it you are not protected.
If your helper wants the exact updates, you need **two** for each server:
| Windows version | .NET update (Dec 8) | Windows update (Dec 10) |
|---|---|---|
| Server 2025 | KB5137282 | KB5143580 |
| Server 2022 | KB5137287 (.NET 4.8) or KB5137284 (.NET 4.8.1) | KB5143584 |
| Server 2019 | KB5137289 (.NET 4.8) or KB5137290 (.NET 4.7.2) | KB5143582 |
| Server 2016 | KB5137295 (.NET 4.8) or KB5134786 (.NET 4.6.2 to 4.7.2) | KB5143581 |
| Windows 11 24H2 / 25H2 | KB5137282 | KB5143579 |
| Windows 10 21H2 / 22H2 | KB5137288 (.NET 4.8) or KB5137285 (.NET 4.8.1) | KB5143583 |
| **Server 2012 / 2012 R2** | **No fix exists** | **No fix exists** |
These numbers come from Microsoft's own pages (checked Dec 14, 2026). Full details: patch/PATCHING_GUIDE.md.

## We have Server 2012 or 2012 R2. What now?
Microsoft will **not** fix these. Their extra paid support ended October 13, 2026.
1. **Today:** take the server off the internet. Your helper can block it at the firewall or allow access only by VPN.
2. **Soon:** move to Windows Server 2022 or 2025. Microsoft supports upgrading 2012 R2 straight to 2025.
3. **Meanwhile:** our community stopgap (patch/ folder) blocks the known attack shapes. It lowers risk. It does **not** make the server safe. Some outside companies sell their own fixes for old Windows. Check them carefully.

## After you update
Ask your helper to **change the server's "machine keys" and passwords**. Criminals may have copied them before you patched, and they keep working after the update. Our script `patch\Rotate-MachineKeys.ps1` does the key part.

## When to get help right away
Call for help **now** if you see locked files, a ransom note, strange new accounts, or the checker report says **Critical**:
1. **Unplug the server's network cable.** Don't turn it off and don't erase anything.
2. Call your IT company or, if you have one, your **cyber insurance** company. Many have a hotline.
3. Report it: **CISA** at https://www.cisa.gov/report, and the **FBI** at https://www.ic3.gov.
4. Schools: **K12 SIX** (soc@k12six.org). Town and county offices: **MS-ISAC** (soc@msisac.org, 866-787-4722). Water utilities: **WaterISAC** (866-H2O-ISAC). Clinics: **Health-ISAC** (+1 321-593-1470).
The step-by-step plan for helpers is in response/RESPONSE_PLAYBOOK.md.

*Prepared for the public by Thomas K. Morgan, II.* Our request is that you test the patch, check that it's useful and meets your needs, then use it. Check it first. If you don't like it, don't use it. If you need it, there you go.
