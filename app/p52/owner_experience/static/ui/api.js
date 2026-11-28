let sessionToken = '';

export function setSessionToken(token) { sessionToken = token; }

export async function api(url, body) {
  const headers = {Accept: 'application/json'};
  if (sessionToken) headers['X-P52-Token'] = sessionToken;
  const options = {headers, cache: 'no-store'};
  if (body !== undefined) {
    options.method = 'POST';
    headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  let response;
  try { response = await fetch(url, options); }
  catch { throw new Error('The local workspace could not be reached. Check the connection and try again.'); }
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    const message = typeof data.error === 'string' && data.error.length < 240 && !data.error.includes('\n') ? data.error : 'The workspace could not complete this action.';
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  return response.json();
}

export function caseURL(id) { return '/api/health/' + encodeURIComponent(id); }
