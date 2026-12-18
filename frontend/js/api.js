export const api = {
  token: sessionStorage.getItem("novaretail-token"),
  user: null,

  setToken(token) {
    this.token = token;
    if (token) sessionStorage.setItem("novaretail-token", token);
    else sessionStorage.removeItem("novaretail-token");
  },

  async request(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (this.token) headers.set("Authorization", `Bearer ${this.token}`);
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    const response = await fetch(path, { ...options, headers });
    if (response.status === 401) {
      this.setToken(null);
      location.hash = "#/login";
      throw new Error("Your session expired. Please sign in again.");
    }
    if (!response.ok) {
      let message = `Request failed (${response.status})`;
      try {
        const body = await response.json();
        message = body.error?.message || body.detail || message;
      } catch (_) {}
      throw new Error(message);
    }
    return response;
  },

  async json(path, options = {}) {
    const response = await this.request(path, options);
    return response.status === 204 ? null : response.json();
  },

  async login(email, password) {
    const response = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error?.message || "Sign-in failed.");
    this.setToken(body.access_token);
    return body;
  },

  async me() {
    this.user = await this.json("/api/v1/auth/me");
    return this.user;
  },
};
