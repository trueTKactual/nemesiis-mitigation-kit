<%@ Page Language="C#" %>
<!DOCTYPE html>
<html><head><title>NemesIIS mitigation test app</title></head>
<body><h1>Sample app OK</h1><p>Server time (UTC): <%= DateTime.UtcNow.ToString("o") %></p>
<p>Query q: <%= Server.HtmlEncode(Request.QueryString["q"] ?? "") %></p></body></html>
