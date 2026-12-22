import { PaukMark } from "./ui/pauk-mark";
import styles from "./status-page.module.css";

const messages = {
  missing: {
    label: "Ошибка 404",
    title: "Страница не найдена",
    text: "Проверьте адрес или перейдите в свой кабинет.",
  },
  section: {
    label: "Временный сбой",
    title: "Не удалось открыть раздел",
    text: "Попробуйте загрузить раздел ещё раз. Если вы только что внесли изменения, проверьте, сохранились ли они.",
    action: "Попробовать снова",
  },
  page: {
    label: "Временный сбой",
    title: "Страница временно недоступна",
    text: "Перезагрузите страницу. Если это не поможет, попробуйте зайти чуть позже.",
    action: "Перезагрузить страницу",
  },
} as const;

type StatusProps = { kind: "missing" } | { kind: "section" | "page"; recover: () => void };

// Fixed destinations perform full navigation even if the client router failed.
const home = "/";
const customer = "/sub/";
const seller = "/seller";

export function StatusPage(props: StatusProps) {
  const message = messages[props.kind];
  return (
    <main className={styles.canvas} aria-labelledby="status-title">
      <section className={styles.card}>
        <header className={styles.header}>
          <a className={styles.brand} href={home} aria-label="PAUK, на главную">
            <span className={styles.mark}><PaukMark /></span>
            <span>PAUK<span className={styles.dot}>.</span></span>
          </a>
          <span className={styles.label}>{message.label}</span>
        </header>
        <div role={props.kind === "missing" ? undefined : "alert"}>
          <h1 className={styles.title} id="status-title">{message.title}</h1>
          <p className={styles.description}>{message.text}</p>
        </div>
        <div className={styles.actions}>
          {props.kind === "missing" ? (
            <>
              <a className={styles.primary} href={customer}>Кабинет клиента</a>
              <a className={styles.secondary} href={seller}>Кабинет продавца</a>
            </>
          ) : (
            <>
              <button type="button" className={styles.primary} onClick={props.recover}>
                {messages[props.kind].action}
              </button>
              <a className={styles.secondary} href={home}>На главную</a>
            </>
          )}
        </div>
      </section>
    </main>
  );
}
