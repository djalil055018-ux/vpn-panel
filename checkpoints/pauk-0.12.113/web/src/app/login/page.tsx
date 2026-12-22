import { SpiderWeb } from "@/components/ui/spider-web";
import { ThemeSwitch } from "@/components/theme-switch";
import { PaukMark } from "@/components/ui/pauk-mark";
import {
  redirect,
} from "next/navigation";

import {
  loginAction,
} from "@/app/actions";

import {
  getSession,
} from "@/lib/auth";

import {
  ru,
} from "@/lib/i18n/ru";

import { WorkshopGate, workshopMetadata } from "@/app/workshop-gate";
import { waitingForPanel } from "@/lib/workshop";

export async function generateMetadata() {
  return await waitingForPanel() ? {} : workshopMetadata;
}

export default async function LoginPage({
  searchParams,
}: {
  searchParams:
    Promise<{
      error?: string;
      access?: string;
      notice?: string;
      changed?: string;
      mfa_disabled?: string;
    }>;
}) {
  const session =
    await getSession();

  if (session) {
    redirect(session.role === "monitor" ? "/monitor" : "/dashboard");
  }

  const query =
    await searchParams;

  if (!await waitingForPanel()) {
    // A PAUK form was submitted after the first sign-in had expired.
    // Send the operator back to the staff form, keeping both logins separate.
    if (query.error === "invalid" || query.error === "rate_limit") {
      redirect("/login?access=1&notice=expired");
    }
    return <WorkshopGate staff={query.access === "1"} notice={query.notice} />;
  }

  return (
    <main className="login-screen pauk-login">
      <div className="login-theme"><ThemeSwitch /></div>
      <aside className="pauk-login-art" aria-label="PAUK">
        <div className="pauk-art-brand"><PaukMark /> PAUK<span>.</span></div>
        <SpiderWeb />
        <div className="pauk-art-copy">
          <div className="pauk-caption">PAUK NETWORK</div>
          <h2>Управление<br />VPN-сетью</h2>
        </div>
      </aside>
      <section className="login-card">
        <div className="pauk-form-brand"><PaukMark /> PAUK<span>.</span></div>
        <div>
          <h1>Вход в панель</h1>
          <p className="muted">Введите данные администратора.</p>
        </div>

        {query.error && (
          <div className="alert error">
            {query.error === "rate_limit"
              ? "Слишком много попыток входа. Повторите через минуту."
              : ru.auth.invalidCredentials}
          </div>
        )}
        {query.mfa_disabled === "1" && <p role="status" className="plan-feedback">Двухфакторный вход отключён. Войдите снова.</p>}
        {query.changed === "1" && <p role="status" className="plan-feedback">Пароль изменён. Войдите с новым паролем.</p>}

        <form
          action={loginAction}
          className="login-form"
          data-workshop-capable="v1"
        >
          <label>
            {ru.auth.username}

            <input
              name="username"
              autoComplete="username"
              required
              maxLength={64}
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              autoFocus
            />
          </label>

          <label>
            {ru.auth.password}

            <input
              type="password"
              name="password"
              autoComplete="current-password"
              maxLength={1024}
              required
            />
          </label>

          <label>Код подтверждения (если включён)<input name="factor" autoComplete="one-time-code" maxLength={64} placeholder="Код приложения или резервный код" /></label>

          <button
            className="button primary"
            type="submit"
          >
            {ru.auth.signIn}
          </button>
        </form>

        
      </section>
    </main>
  );
}
