<!-- group: User manual -->
<!-- screen: settings/web_cert.html -->
# Web certificate

The certificate that FORGE shows to your browser, so that the connection is private and there is no warning. Change it here before it expires.

> **Where to find it:** Settings › System › Web certificate.  
> **Who can use it:** administrators.

![The page of the web certificate](../static/manual/set_webcert.webp)

1. What to do in your type of installation.

## FORGE in Docker

1. Get the new certificate as two files: `fullchain.pem` and `privkey.pem`.
2. On the server, replace the files with the same names in the TLS folder of FORGE.
3. Run `docker compose restart nginx`. Without it, FORGE takes them within six hours.

## FORGE installed directly on a server

1. Choose the certificate file and the key file.
2. Click **Install**. FORGE checks that they belong together. If something fails, the old certificate stays.

## If something goes wrong

- **The browser still shows the old one.** Close the tab and open it again.
- **The browser says it is not trusted.** The file has only the first certificate. Ask for the complete chain.
