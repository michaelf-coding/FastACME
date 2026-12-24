# Merkle Tree Certificates and ML-DSA keys

[FastACME](../README.md) / Merkle Tree Certificates

[Merkle Tree Certificates](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/) add post-quantum authentication to TLS. They need an ML-DSA private key and a certificate profile that issues them. The specification is still a draft. **Use a test CA until your CA offers them in production and your clients accept them.**

Let's Encrypt issues them in its [staging environment](https://letsencrypt.org/docs/staging-environment/) with the [`mtcshortlived` profile](https://letsencrypt.org/docs/profiles/#mtcshortlived). These certificates are valid for about six days. Browsers and operating systems do not trust them.

## Order a test certificate

```shell
./wacs --test --source manual --host www.example.com --csr mldsa --profile mtcshortlived --store pemfiles --pemfilespath /etc/ssl/example
```

Add the validation options you normally use. In the interactive menu, choose **ML-DSA** as the private key type and pass `--profile` on the command line.

`--csr mldsa` also works with a private CA that signs regular X.509 certificates for ML-DSA keys. Publicly trusted CAs do not issue those.

## Choose a parameter set

`Csr.MlDsa.ParameterSet` in `settings.json` accepts `ML-DSA-44` (default), `ML-DSA-65` or `ML-DSA-87`. Let's Encrypt staging expects `ML-DSA-44`. A renewal with `--reuse-privatekey` keeps its existing key when this setting changes.

## Check the server

| Destination | Requirement |
| --- | --- |
| PEM or PFX files | The program that reads the files must support ML-DSA. OpenSSL supports it from version 3.5. |
| Windows Certificate Store | A Windows version with ML-DSA support. FastACME stops with an error on other versions. |
| IIS | Confirm that your Windows build accepts ML-DSA server certificates before you change a binding. |

PEM private keys are always written as PKCS#8 with only the seed, which OpenSSL and Go both read. `Store.PemFiles.KeyFormat` does not apply to them.

Keep an RSA or EC certificate on every public endpoint. Clients without ML-DSA support cannot connect with an ML-DSA certificate.

## Limits

- FastACME installs the standalone certificate, which works without further information in the client. It does not download the smaller landmark-relative certificate, even if the CA offers one.
- If a certificate has no authority key identifier, the CA cannot suggest a renewal time for it. FastACME then uses only its own schedule.
- FastACME does not verify the inclusion proof or cosignatures in the certificate.
- The ACME account key remains an EC or RSA key.
