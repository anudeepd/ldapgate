//! Login page rendering and redirect safety.

const LOGIN_SCRIPT: &str = r#"<script nonce="__NONCE__">
(function () {
  const loginForm = document.getElementById('login-form');
  const btn = document.getElementById('submit-btn');
  const label = btn && btn.querySelector('.submit-label');
  if (!loginForm || !btn || !label) return;
  const csrfRefreshTimeoutMs = 5000;
  let loginSubmitting = false;

  async function refreshCsrfToken() {
    const controller = new AbortController();
    const deadline = setTimeout(function () {
      controller.abort();
    }, csrfRefreshTimeoutMs);
    try {
      const refreshUrl = new URL(loginForm.action, window.location.href);
      refreshUrl.searchParams.set('csrf_refresh', '1');
      const response = await fetch(refreshUrl, {
        credentials: 'same-origin',
        headers: { Accept: 'text/html' },
        cache: 'no-store',
        redirect: 'error',
        signal: controller.signal,
      });
      if (!response.ok) return;
      // Parse only the token input to avoid CSP reports from a full-page parse.
      const field = (await response.text()).match(
        /<input\b[^>]*\bname\s*=\s*(?:["']csrf_token["']|csrf_token(?=[\s/>]))[^>]*>/i
      );
      const current = loginForm.querySelector('input[name="csrf_token"]');
      if (!field || !current) return;
      const template = document.createElement('template');
      template.innerHTML = field[0];
      const fresh = template.content.querySelector('input[name="csrf_token"]');
      if (fresh && fresh.value) current.value = fresh.value;
    } finally {
      clearTimeout(deadline);
    }
  }

  loginForm.addEventListener('submit', function (event) {
    event.preventDefault();
    if (loginSubmitting) return;
    label.textContent = 'Signing in…';
    btn.disabled = true;
    loginForm.setAttribute('aria-busy', 'true');
    btn.classList.add('loading');
    loginSubmitting = true;
    const submitForm = function () {
      HTMLFormElement.prototype.submit.call(loginForm);
    };
    refreshCsrfToken().then(submitForm, submitForm);
  });

  window.addEventListener('pageshow', function (event) {
    if (!event.persisted) return;
    label.textContent = 'Sign in';
    btn.disabled = false;
    btn.classList.remove('loading');
    loginForm.removeAttribute('aria-busy');
    loginSubmitting = false;
  });
})();
</script>"#;

pub fn login_script(nonce: &str) -> String {
    LOGIN_SCRIPT.replace("__NONCE__", &escape(nonce))
}

pub fn login_page(
    app_name: &str,
    action: &str,
    csrf: &str,
    redirect: &str,
    error: Option<&str>,
    nonce: &str,
) -> String {
    let error = error
        .map(|message| format!(r#"<p class="error" role="alert">{}</p>"#, escape(message)))
        .unwrap_or_default();
    let script = login_script(nonce);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>{app} — Sign in</title>
<style nonce="{nonce}">
:root{{color-scheme:dark}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#080b12;color:#e5e9f0;font:14px/1.5 ui-sans-serif,system-ui,sans-serif}}
main{{width:min(100% - 32px,360px);padding:28px;border:1px solid #263247;border-radius:12px;background:#0e1420;box-shadow:0 24px 70px rgba(0,0,0,.45)}}
h1{{margin:0 0 4px;font-size:18px}}
p.lead{{margin:0 0 20px;color:#8d99ad;font-size:12px}}
label{{display:block;margin:12px 0 6px;color:#aab4c5;font-size:12px}}
input{{width:100%;height:38px;padding:0 10px;border:1px solid #33415a;border-radius:6px;background:#080d16;color:#f4f6fa}}
button{{width:100%;height:38px;margin-top:18px;border:1px solid #5b4bc4;border-radius:6px;background:#6d56e8;color:#fff;font-weight:600;cursor:pointer}}
button:hover{{background:#7c65f2}}
button:disabled{{opacity:.7;cursor:wait}}
.error{{margin:0 0 12px;padding:8px 10px;border:1px solid #743943;border-radius:6px;background:#29171d;color:#ffc1c7;font-size:12px}}
</style>
</head>
<body>
<main>
<h1>{app}</h1>
<p class="lead">Sign in with your directory account.</p>
{error}
<form method="post" action="{action}" id="login-form">
<input type="hidden" name="csrf_token" value="{csrf}"/>
<input type="hidden" name="redirect" value="{redirect}"/>
<label for="username">Username</label>
<input id="username" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" autofocus required/>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required/>
<button type="submit" id="submit-btn"><span class="submit-label">Sign in</span></button>
</form>
</main>
{script}
</body>
</html>"#,
        app = escape(app_name),
        action = escape(action),
        csrf = escape(csrf),
        redirect = escape(redirect),
        error = error,
        nonce = escape(nonce),
        script = script,
    )
}

pub fn safe_redirect(raw: &str) -> String {
    if raw
        .chars()
        .any(|character| !character.is_ascii() || character.is_ascii_control())
    {
        return "/".to_string();
    }
    let raw = raw.trim();
    let lowered = raw.to_ascii_lowercase();
    if raw.starts_with('/')
        && !raw.starts_with("//")
        && !raw.starts_with("/\\")
        && !raw.contains('\\')
        && !raw.contains("/..")
        && !lowered.contains("/%2e")
        && !lowered.contains(".%2e")
        && !lowered.contains("%2f")
        && !lowered.contains("%5c")
    {
        raw.to_string()
    } else {
        "/".to_string()
    }
}

pub fn escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            other => output.push(other),
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_stay_on_site() {
        assert_eq!(safe_redirect("/files/a"), "/files/a");
        assert_eq!(safe_redirect("https://evil.example"), "/");
        assert_eq!(safe_redirect("//evil.example/x"), "/");
        assert_eq!(safe_redirect("/a\\b"), "/");
        assert_eq!(safe_redirect("/a\r\nLocation: x"), "/");
        assert_eq!(safe_redirect("/a\tb"), "/");
        assert_eq!(safe_redirect("/%2f%2fevil"), "/");
        assert_eq!(safe_redirect("/a/%2e%2e/b"), "/");
        assert_eq!(safe_redirect("/..%2fevil"), "/");
        assert_eq!(safe_redirect("/\\evil"), "/");
        assert_eq!(safe_redirect("/a\\%2e%2e/b"), "/");
        assert_eq!(safe_redirect("/a.%2e/b"), "/");
        assert_eq!(safe_redirect("/a%5cb"), "/");
        assert_eq!(safe_redirect("/café"), "/");
        assert_eq!(safe_redirect("/a\x01b"), "/");
        assert_eq!(safe_redirect("/a\x7fb"), "/");
    }

    #[test]
    fn login_page_escapes_every_input() {
        let page = login_page(
            "<app>",
            "/_auth/login",
            "csrf",
            "/x?a=1&b=2",
            Some("<bad>\"'"),
            "nonce",
        );
        assert!(page.contains("&lt;app&gt;"));
        assert!(page.contains("&lt;bad&gt;"));
        assert!(page.contains("a=1&amp;b=2"));
        assert!(page.contains(r#"<style nonce="nonce">"#));
        assert!(page.contains(r#"name="csrf_token""#));
        assert!(!page.contains("<bad>"));
    }

    #[test]
    fn login_page_embeds_the_shared_submit_script() {
        let page = login_page("App", "/_auth/login", "csrf", "/", None, "nonce");
        assert!(page.contains(r#"<script nonce="nonce">"#));
        assert!(page.contains("const csrfRefreshTimeoutMs = 5000;"));
        assert!(page.contains("refreshCsrfToken()"));
        assert!(page.contains("event.preventDefault();"));
        assert!(page.contains("redirect: 'error'"));
        assert!(page.contains("csrf_refresh"));
        assert!(page.contains("csrf_token(?="));
        assert!(page.contains("pageshow"));
        assert!(!page.contains("requestAnimationFrame"));
        assert!(!page.contains("history.replaceState"));
    }

    #[test]
    fn login_script_escapes_the_nonce() {
        let script = login_script("\"<");
        assert!(script.contains(r#"nonce="&quot;&lt;""#));
        assert!(!script.contains("\"<"));
    }
}
