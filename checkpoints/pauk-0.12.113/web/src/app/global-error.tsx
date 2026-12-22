"use client";

import { StatusPage } from "@/components/status-page";
import styles from "@/components/status-page.module.css";

export default function GlobalError() {
  return (
    <html lang="ru" className={styles.document}>
      <head>
        <title>Страница временно недоступна · PAUK</title>
        <meta name="robots" content="noindex, nofollow" />
        <meta name="referrer" content="no-referrer" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
      </head>
      <body>
        <StatusPage kind="page" recover={() => window.location.reload()} />
      </body>
    </html>
  );
}
