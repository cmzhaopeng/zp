// Demo business system that delegates MFA (TOTP) to the mfa-service.
//
// Flow:
//  1. Register with email + static password.
//  2. First login: verify password -> forced to scan a QR (MFA enrollment).
//     After entering the first 6-digit code, MFA is bound.
//  3. Subsequent logins: email + password + 6-digit code.
//
// User accounts (email, bcrypt password hash, mfa_enrolled) live locally in
// users.json. The TOTP secret NEVER touches this app's storage -- it is owned
// by mfa-service. This app only calls mfa-service over HTTP with a service key.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/crypto/bcrypt"
)

// ---------- config ----------

var (
	listenAddr = env("LISTEN_ADDR", ":9090")
	mfaBaseURL = env("MFA_BASE_URL", "http://localhost:8088")
	mfaAPIKey  = env("MFA_API_KEY", "00000000000000000000000000000000")
	usersFile  = env("USERS_FILE", "users.json")
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// ---------- user store (local, JSON-backed) ----------

type User struct {
	Email        string `json:"email"`
	PasswordHash string `json:"password_hash"`
	MFAEnrolled  bool   `json:"mfa_enrolled"`
}

type Store struct {
	mu    sync.Mutex
	Users map[string]*User `json:"users"`
}

var store = &Store{Users: map[string]*User{}}

func (s *Store) load() {
	b, err := os.ReadFile(usersFile)
	if err != nil {
		return // first run
	}
	_ = json.Unmarshal(b, s)
	if s.Users == nil {
		s.Users = map[string]*User{}
	}
}

func (s *Store) save() {
	b, _ := json.MarshalIndent(s, "", "  ")
	_ = os.WriteFile(usersFile, b, 0o600)
}

// ---------- sessions (in-memory) ----------

type Session struct {
	Email string
	Authed bool // true only after MFA passed
}

var (
	sessMu   sync.Mutex
	sessions = map[string]*Session{}
)

func newSession(email string) string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	sid := hex.EncodeToString(buf)
	sessMu.Lock()
	sessions[sid] = &Session{Email: email}
	sessMu.Unlock()
	return sid
}

func getSession(r *http.Request) (string, *Session) {
	c, err := r.Cookie("sid")
	if err != nil {
		return "", nil
	}
	sessMu.Lock()
	defer sessMu.Unlock()
	return c.Value, sessions[c.Value]
}

func setCookie(w http.ResponseWriter, sid string) {
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: sid, Path: "/", HttpOnly: true})
}

// ---------- mfa-service client ----------

func mfaReq(method, path, userID string, body []byte) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, mfaBaseURL+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+mfaAPIKey)
	req.Header.Set("X-User-ID", userID)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, rb, nil
}

// mfaEnroll returns the otpauth URI for the QR. If the user is already enrolled
// server-side (409) it revokes and re-enrolls so the demo can always show a QR.
func mfaEnroll(email string) (uri string, err error) {
	code, body, err := mfaReq(http.MethodPost, "/v1/enroll", email, nil)
	if err != nil {
		return "", err
	}
	if code == http.StatusConflict {
		if _, _, err = mfaReq(http.MethodDelete, "/v1/enroll", email, nil); err != nil {
			return "", err
		}
		code, body, err = mfaReq(http.MethodPost, "/v1/enroll", email, nil)
		if err != nil {
			return "", err
		}
	}
	if code != http.StatusCreated && code != http.StatusOK {
		return "", fmt.Errorf("enroll failed: http %d: %s", code, body)
	}
	var out struct {
		Secret string `json:"secret"`
		URI    string `json:"uri"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	return out.URI, nil
}

func mfaVerify(email, otp string) (bool, error) {
	b, _ := json.Marshal(map[string]string{"code": otp})
	code, _, err := mfaReq(http.MethodPost, "/v1/verify", email, b)
	if err != nil {
		return false, err
	}
	return code == http.StatusOK, nil
}

// ---------- pages ----------

// page renders a full HTML document with the given body markup.
func page(w http.ResponseWriter, bodyHTML string) {
	fmt.Fprintf(w, `<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Demo 业务系统 · MFA</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:460px;margin:40px auto;padding:0 16px;color:#222}
 h2{margin-top:0} .card{border:1px solid #ddd;border-radius:12px;padding:24px;box-shadow:0 2px 10px rgba(0,0,0,.05)}
 input{width:100%%;padding:10px;margin:6px 0 14px;border:1px solid #ccc;border-radius:8px;box-sizing:border-box;font-size:16px}
 button{width:100%%;padding:12px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-size:16px;cursor:pointer}
 button:hover{background:#1d4ed8} a{color:#2563eb} .err{color:#c0392b;margin:8px 0} .muted{color:#666;font-size:14px}
 img.qr{display:block;margin:16px auto;border:8px solid #fff} code{background:#f3f4f6;padding:2px 6px;border-radius:4px}
 .otp input{letter-spacing:8px;text-align:center;font-size:24px} .links{margin-top:16px;text-align:center}
</style></head><body><div class="card">%s</div></body></html>`, bodyHTML)
}

func esc(s string) string { return template.HTMLEscapeString(s) }

// ---------- handlers ----------

func hRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		page(w, `<h2>注册</h2>
<form method="post">
 <label>邮箱</label><input name="email" type="email" required>
 <label>静态密码</label><input name="password" type="password" required minlength="6">
 <button>注册</button>
</form><div class="links"><a href="/login">已有账号,去登录</a></div>`)
		return
	}
	email := r.FormValue("email")
	pw := r.FormValue("password")
	store.mu.Lock()
	defer store.mu.Unlock()
	if _, ok := store.Users[email]; ok {
		page(w, `<h2>注册</h2><div class="err">该邮箱已注册。</div><div class="links"><a href="/login">去登录</a></div>`)
		return
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	store.Users[email] = &User{Email: email, PasswordHash: string(hash)}
	store.save()
	page(w, fmt.Sprintf(`<h2>注册成功</h2><p class="muted">账号 <code>%s</code> 已创建。首次登录时需要绑定 MFA。</p><div class="links"><a href="/login">去登录</a></div>`, esc(email)))
}

func hLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		page(w, `<h2>登录</h2>
<form method="post">
 <label>邮箱</label><input name="email" type="email" required>
 <label>静态密码</label><input name="password" type="password" required>
 <button>登录</button>
</form><div class="links"><a href="/register">没有账号?去注册</a></div>`)
		return
	}
	email := r.FormValue("email")
	pw := r.FormValue("password")
	store.mu.Lock()
	u := store.Users[email]
	store.mu.Unlock()
	if u == nil || bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(pw)) != nil {
		page(w, `<h2>登录</h2><div class="err">邮箱或密码错误。</div><div class="links"><a href="/login">重试</a></div>`)
		return
	}
	// Password OK -> create a not-yet-authed session, force MFA step.
	sid := newSession(email)
	setCookie(w, sid)
	if u.MFAEnrolled {
		http.Redirect(w, r, "/mfa/challenge", http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/mfa/setup", http.StatusSeeOther)
	}
}

func hMFASetup(w http.ResponseWriter, r *http.Request) {
	sid, s := getSession(r)
	if s == nil || s.Authed {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		otp := r.FormValue("code")
		ok, err := mfaVerify(s.Email, otp)
		if err != nil {
			page(w, fmt.Sprintf(`<h2>绑定失败</h2><div class="err">%s</div><div class="links"><a href="/mfa/setup">重试</a></div>`, esc(err.Error())))
			return
		}
		if !ok {
			page(w, `<h2>MFA 绑定</h2><div class="err">验证码不正确,请用 App 当前显示的 6 位码重试。</div><div class="links"><a href="/mfa/setup">重新扫码</a></div>`)
			return
		}
		// bind success
		store.mu.Lock()
		if u := store.Users[s.Email]; u != nil {
			u.MFAEnrolled = true
			store.save()
		}
		store.mu.Unlock()
		sessMu.Lock()
		sessions[sid].Authed = true
		sessMu.Unlock()
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	// GET: enroll + show QR
	uri, err := mfaEnroll(s.Email)
	if err != nil {
		page(w, fmt.Sprintf(`<h2>MFA 绑定</h2><div class="err">无法连接 MFA 服务:%s</div>`, esc(err.Error())))
		return
	}
	png, _ := qrcode.Encode(uri, qrcode.Medium, 256)
	dataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	page(w, fmt.Sprintf(`<h2>首次登录:绑定 MFA</h2>
<p class="muted">用验证器 App 扫描下方二维码(需支持 <b>SHA256</b>:FreeOTP / Authy / Microsoft Authenticator / 1Password),然后输入 App 显示的 6 位动态码完成绑定。</p>
<img class="qr" src="%s" width="256" height="256" alt="MFA QR">
<form method="post" class="otp">
 <input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="000000" required autofocus>
 <button>确认绑定并登录</button>
</form>`, dataURI))
}

func hMFAChallenge(w http.ResponseWriter, r *http.Request) {
	sid, s := getSession(r)
	if s == nil || s.Authed {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		otp := r.FormValue("code")
		ok, err := mfaVerify(s.Email, otp)
		if err != nil {
			page(w, fmt.Sprintf(`<h2>验证失败</h2><div class="err">%s</div><div class="links"><a href="/mfa/challenge">重试</a></div>`, esc(err.Error())))
			return
		}
		if !ok {
			page(w, `<h2>MFA 验证</h2><div class="err">验证码不正确或已过期。</div><div class="links"><a href="/mfa/challenge">重试</a></div>`)
			return
		}
		sessMu.Lock()
		sessions[sid].Authed = true
		sessMu.Unlock()
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	page(w, `<h2>MFA 验证</h2><p class="muted">请输入验证器 App 当前显示的 6 位动态码。</p>
<form method="post" class="otp">
 <input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="000000" required autofocus>
 <button>验证并登录</button>
</form>`)
}

func hDashboard(w http.ResponseWriter, r *http.Request) {
	_, s := getSession(r)
	if s == nil || !s.Authed {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	page(w, fmt.Sprintf(`<h2>登录成功 ✅</h2>
<p>欢迎,<code>%s</code>。你已通过 <b>邮箱密码 + MFA 动态码</b> 双因素认证。</p>
<p class="muted">下次登录:邮箱 + 密码 + App 上的 6 位动态码。</p>
<form method="post" action="/logout"><button>退出登录</button></form>`, esc(s.Email)))
}

func hLogout(w http.ResponseWriter, r *http.Request) {
	sid, _ := getSession(r)
	if sid != "" {
		sessMu.Lock()
		delete(sessions, sid)
		sessMu.Unlock()
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func hHome(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	_, s := getSession(r)
	if s != nil && s.Authed {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func main() {
	store.load()
	mux := http.NewServeMux()
	mux.HandleFunc("/", hHome)
	mux.HandleFunc("/register", hRegister)
	mux.HandleFunc("/login", hLogin)
	mux.HandleFunc("/mfa/setup", hMFASetup)
	mux.HandleFunc("/mfa/challenge", hMFAChallenge)
	mux.HandleFunc("/dashboard", hDashboard)
	mux.HandleFunc("/logout", hLogout)

	srv := &http.Server{Addr: listenAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("demo-business listening on %s (mfa=%s)", listenAddr, mfaBaseURL)
	log.Fatal(srv.ListenAndServe())
}
