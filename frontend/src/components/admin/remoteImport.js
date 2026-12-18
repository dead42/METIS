export function remoteTransportWarning(url, verifyTls) {
  if (/^\s*http:\/\//i.test(url)) {
    return `HTTP transmits credentials and data unencrypted.${verifyTls ? ' The server rejects HTTP while TLS verification is enabled; use HTTPS or explicitly disable verification.' : ''}`
  }
  return verifyTls ? '' : 'TLS certificate verification is disabled. Credentials and data may be exposed to an impersonating server.'
}
