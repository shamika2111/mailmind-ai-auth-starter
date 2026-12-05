async function postJSON(url, data) {
  const response = await fetch(url, {
    method: "POST", headers: { "Content-Type": "application/json" },
    credentials: "same-origin", body: JSON.stringify(data)
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || "Request failed.");
  return result;
}
function showMessage(message) {
  const el = document.querySelector("#message");
  if (el) el.textContent = message || "";
}
document.addEventListener("DOMContentLoaded", () => {
  const login = document.querySelector("#login-form");
  if (login) login.addEventListener("submit", async (event) => {
    event.preventDefault(); showMessage("");
    try {
      const data = Object.fromEntries(new FormData(login));
      const result = await postJSON("/api/auth/login", data);
      location.href = result.redirect;
    } catch (error) { showMessage(error.message); }
  });

  const signup = document.querySelector("#signup-form");
  if (signup) signup.addEventListener("submit", async (event) => {
    event.preventDefault(); showMessage("");
    try {
      const data = Object.fromEntries(new FormData(signup));
      const result = await postJSON("/api/auth/signup", data);
      location.href = result.redirect;
    } catch (error) { showMessage(error.message); }
  });

  const forgot = document.querySelector("#forgot-form");
  if (forgot) forgot.addEventListener("submit", async (event) => {
    event.preventDefault(); showMessage("");
    try {
      const result = await postJSON("/api/auth/forgot-password", Object.fromEntries(new FormData(forgot)));
      showMessage(result.message);
    } catch (error) { showMessage(error.message); }
  });

  const logout = document.querySelector("#logout");
  if (logout) logout.addEventListener("click", async () => {
    try { await postJSON("/api/auth/logout", {}); location.href = "/login.html"; }
    catch (error) { showMessage(error.message); }
  });

  if (document.querySelector("#welcome-user")) loadUser(false);
  if (document.querySelector("#dashboard-user")) loadUser(true);
});

async function loadUser(showAccounts) {
  try {
    const response = await fetch("/api/me", { credentials: "same-origin" });
    if (!response.ok) { location.href = "/login.html"; return; }
    const data = await response.json();
    const target = document.querySelector(showAccounts ? "#dashboard-user" : "#welcome-user");
    if (target) target.textContent = data.user.full_name;
    if (showAccounts) {
      const list = document.querySelector("#accounts");
      if (!data.gmailAccounts.length) list.textContent = "No Gmail accounts connected yet.";
      else {
        list.innerHTML = "";
        data.gmailAccounts.forEach((account) => {
          const item = document.createElement("div");
          item.className = "account";
          const email = document.createElement("span");
          email.textContent = account.gmail_email;
          const link = document.createElement("a");
          link.href = `/inbox.html?accountId=${encodeURIComponent(account.id)}`;
          link.textContent = "Open inbox";
          item.append(email, link); list.append(item);
        });
      }
    }
  } catch { location.href = "/login.html"; }
}
