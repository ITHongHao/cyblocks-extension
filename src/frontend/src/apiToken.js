// The API requires a per-session token (see backend/api.py). It arrives in the URL fragment
// (http://localhost:5173/#token=...), which the browser never sends over the network, so a container
// that can reach this app or the API cannot learn it. We keep it in sessionStorage and add it to
// every request to the API.
const API = "http://127.0.0.1:8000";
const KEY = "cyblocksApiToken";

// true when the address carried a token (which is then taken out of the address bar)
function takeToken() {
  const m = /[#&]token=([^&]+)/.exec(window.location.hash);
  if (!m) return false;
  sessionStorage.setItem(KEY, decodeURIComponent(m[1]));
  window.history.replaceState(null, "", window.location.pathname + window.location.search);
  return true;
}

export function installApiToken() {
  takeToken();
  const nativeFetch = window.fetch.bind(window);
  let warned = false;
  // pasting a new tokened address into an open tab only changes the fragment: no reload happens
  window.addEventListener("hashchange", () => { if (takeToken()) warned = false; });
  window.fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    if (!url.startsWith(API)) return nativeFetch(input, init);
    const token = sessionStorage.getItem(KEY);
    const headers = new Headers(init.headers || {});
    if (token) headers.set("Authorization", `Bearer ${token}`);
    const res = await nativeFetch(input, { ...init, headers });
    if (res.status === 401 && !warned) {
      warned = true;
      alert("The API refused the request: open the IDE with the URL printed by start.sh / the API " +
            "(http://localhost:5173/#token=...). It carries this session's token.");
    }
    return res;
  };
}
