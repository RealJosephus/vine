export async function post(url, challenge, options = {}) {
  const { token, headers = {}, timeoutMs = 90_000 } = options;
  const reqHeaders = {
    "Content-Type": "application/octet-stream",
    ...headers,
  };
  if (token) reqHeaders["X-AxDRM-Message"] = token;

  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: reqHeaders,
      body: challenge,
      signal: ac.signal,
    });
    if (!res.ok) {
      throw new Error(`license server returned HTTP ${res.status}`);
    }
    return new Uint8Array(await res.arrayBuffer());
  } finally {
    clearTimeout(timer);
  }
}
