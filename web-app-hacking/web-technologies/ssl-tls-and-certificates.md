# SSL/TLS and Certificates

This page is for TLS configuration testing and certificate handling in a web context. Passive certificate discovery and domain investigation belong in Cyber Intelligence.

## Tools

* [TLSRef Configurator](https://configurator.tlsref.org/) - Generates TLS configuration examples for supported servers and compatibility profiles.
* [SSL Cipher Suite Enum](https://github.com/portcullislabs/ssl-cipher-suite-enum) - ssl-cipher-suite enum is a Perl script to enumerate supported SSL cipher suites supported by network services (principally HTTPS)
  * &#x20;[https://labs.portcullis.co.uk/tools/ssl-cipher-suite-enum/](https://labs.portcullis.co.uk/tools/ssl-cipher-suite-enum/)
* [testssl.sh](https://github.com/drwetter/testssl.sh) - Audits ciphers, protocols, certificate details, and common TLS vulnerabilities.
* [sslScrape](https://github.com/cheetz/sslScrape) - strips hostnames form certs over port 443 connections
* [SSLyze](https://github.com/nabla-c0d3/sslyze) - Tests which TLS versions and cipher suites a server accepts. [Official scan reference](https://blog.adqt.fr/sslyze/documentation/available-scan-commands.html#cipher-suites)

  In an empty working directory, create a temporary test certificate and start a TLS 1.2-only server on loopback.

  ```sh
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -keyout local.key -out local.crt
  openssl s_server -accept 127.0.0.1:8443 -cert local.crt -key local.key -tls1_2 -www
  ```

  In a second terminal, scan the local listener with SSLyze 7.0.1.

  ```sh
  python -m sslyze --tlsv1_2 --tlsv1_3 --json_out tls.json 127.0.0.1:8443
  ```

  Under `server_scan_results[0].scan_result`, check that both cipher-suite scans completed. Compare each scan's `result.accepted_cipher_suites` list. The TLS 1.2 list has entries, and the TLS 1.3 list is empty. Stop the test server with Ctrl-C when finished.

* [tls\_prober](https://github.com/WestpointLtd/tls\_prober) - A tool to fingerprint SSL/TLS servers

#### Certificate search

* [Crt.sh](https://crt.sh/) - Certificate Search
* [tls.bufferover.run](https://tls.bufferover.run/) - Quickly find certificates in IPv4 space
* [CertSpotter](https://sslmate.com/certspotter/) - Monitors your domains for expiring, unauthorized, and invalid SSL certificates
* [SynapsInt](https://synapsint.com/) - The unified OSINT research tool
* [Censys Certificate Dataset](https://docs.censys.com/docs/platform-certificate-dataset) - Certificate search documentation.
* [Microsoft Defender Threat Intelligence](https://www.microsoft.com/en-us/security/business/siem-and-xdr/microsoft-defender-threat-intelligence) - RiskIQ PassiveTotal has been folded into Microsoft Defender Threat Intelligence.

## OpenSSL

* [OpenSSL Cookbook](https://www.feistyduck.com/library/openssl-cookbook/)

Used to create self signed certificates for SSL encryption

```
# openssl req -newkey rsa:2048 -nodes -keyout bind_shell.key -x509 -days 362 -out certificate.crt
```

* Tags
  * req - initiate a new certificate signing request
  * newkey - generate a new private key
  * rsa:2048 - use RSA encryption with a 2,048-bit key length
  * \-nodes - store the private key without passphrase protection
  * \-keyout - save the key to a file
  * \-x509 - output a self-signed cert instead of a certificate request
  * \-days - set validity period
  * \-out - save this certificate to a file
* Generate a self signed Certificate for a CA

```
# cat certificate.key certificate.crt > certificate.pem
```

* Create a .pem file for use with tools like socat

```
# openssl req -new -x509 -keyout ca.key -out ca.crt -config openssl.cnf
```

* You will be prompted for certain pieces of information as well as a password which can be used when signing certificates in the future, so do not forget this! Two files will be outputted: `ca.key` which contains the CA’s private key, and `ca.crt` which contains the CA’s public key certificate.
* _Attacking Network Protocols - pg.200_
