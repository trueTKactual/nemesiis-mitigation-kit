<%@ Page Language="C#" %>
<html><body>AspFilterSessionId present: <%= string.IsNullOrEmpty(Request.Headers["AspFilterSessionId"]) ? "no" : "yes" %></body></html>
