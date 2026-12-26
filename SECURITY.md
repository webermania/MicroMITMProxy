# Security

## Reporting a vulnerability

Please report it privately: on the repository's **Security** tab choose **Report a vulnerability**. Do not open a public
issue for it. You get an answer within a week; a fix and a new version follow as fast as the fault allows, and the
changelog names what was wrong.

A report is most useful with the version (the first line the proxy writes), the operating system, the command line and
the log lines around the event. Remove passwords and tokens from log lines first: the log contains the traffic.

## What counts

The proxy is a debugging tool that a program starts on its own machine. These are vulnerabilities:

- the proxy can be reached from another machine, or made to listen on another address than `127.0.0.1`;
- a client or an origin can end the proxy, make it hang or make its memory grow without limit;
- an origin's certificate is accepted although it does not verify (without `-insecure-upstream`);
- the private key of the certificate authority, or a key of a certificate made for a host, leaves the proxy;
- traffic of one connection reaches another connection.

These are not, because they are what the tool is for or what it documents:

- the log on stdout contains everything, including passwords, tokens and cookies;
- every program and user on the same machine can send traffic through the proxy (it asks for no password);
- a program that trusts the proxy's certificate authority can have its TLS traffic read by whoever holds `ca.key`.

## The key pair in old versions of this repository

Until version 2.0.0 this repository contained a sample certificate authority, `ca.crt` with its private key `ca.key`.
That private key is public for good: anyone can make certificates with it that this authority vouches for. It is in
the repository's history and stays there.

If you ever imported that certificate into a trust store (of an operating system, a browser, a Java or Node
installation), **remove it**. You recognise it by:

| | |
|---|---|
| Subject | `O=MicroMITMProxy, CN=MicroMITMProxy-CA` |
| Serial number | `3A83EABC99B468D6487C160601625DB62968A1D7` |
| Valid until | 21 July 2027 |
| SHA-256 fingerprint | `57:09:6F:0A:EB:61:CA:3B:F0:B1:4A:DB:75:AA:56:EA:DB:DD:6F:6A:D0:56:DB:1F:F6:54:36:CF:01:9A:19:F4` |

Since 2.0.0 the proxy creates a certificate authority of its own on first start, on your machine, and its key never
leaves that folder. Its subject is `O=MicroMITMProxy, CN=MicroMITMProxy local CA <date>`.

## Supported versions

The latest release gets fixes.
