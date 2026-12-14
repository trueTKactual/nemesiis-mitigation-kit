<%@ Page Language="C#" %>
<%-- CI fixture: an ordinary Web Forms page so a junk __VIEWSTATE POST makes ASP.NET log event 1316 (code 4009). Contains no logic. --%>
<!DOCTYPE html>
<html><head><title>ViewState fixture</title></head>
<body><form id="f1" runat="server"><asp:Label ID="l1" runat="server" Text="ViewState fixture" /><asp:Button ID="b1" runat="server" Text="Post" /></form></body></html>
