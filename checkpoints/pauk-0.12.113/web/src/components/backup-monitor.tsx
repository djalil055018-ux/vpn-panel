"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useEffectEvent, useState, useTransition } from "react";
import { watchBackupHealth } from "@/lib/backup-health-clock";
import { backupExpiryTimes, backupHealthAt, type BackupHealth, type BackupHealthCard, type BackupHealthState } from "@/lib/backup-health-schema";

const descriptions: Record<BackupHealthState, [string, string]> = {
  verified: ["Копия на втором сервере проверена", "Восстановленная база совпала с исходным снимком. Хранилище прошло проверку целостности."],
  blocked: ["Создание копии приостановлено", "Дождитесь завершения обновления панели. Если статус не изменится, проверьте журнал обновления."],
  backup_failed: ["Ошибка создания копии", "Проверьте свободное место и журнал локального резервирования. Сведения ниже относятся к последнему сохранённому снимку."],
  invalid: ["Результат проверки недостоверен", "Сверьте время на обоих серверах и проверьте журнал резервирования. Сохраните имеющиеся копии."],
  running: ["Идёт создание или проверка", "Статус изменится после завершения задачи. Пока показаны сведения о предыдущей проверке."],
  missing: ["Проверенной копии пока нет", "Проверьте расписание на исходном сервере и дождитесь первой успешной проверки базы."],
  stale: ["Нужна свежая копия", "Снимок старше 36 часов. Проверьте расписание и результат последнего запуска на исходном сервере."],
  copy_failed: ["Ошибка копирования или проверки", "Проверьте журнал отправки на исходном сервере и журнал проверки хранилища на втором."],
  peer_unavailable: ["Нет свежего ответа второго сервера", "Проверьте подключение к хранилищу и службу наблюдения на втором сервере. Без ответа состояние внешней копии неизвестно."],
  copy_pending: ["Последняя копия ещё не подтверждена", "Сверьте время следующей отправки. До получения подтверждения сведения о хранилище могут относиться к предыдущей копии."],
  audit_stale: ["Проверка целостности давно не выполнялась", "За последние два часа нет результата проверки. Проверьте расписание и журнал на втором сервере."],
  automation_off: ["Расписание требует проверки", "Проверьте, включены ли задачи создания, отправки и проверки копий на обоих серверах."],
};

const moscow = new Intl.DateTimeFormat("ru-RU", {
  timeZone: "Europe/Moscow", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit",
});

function when(value: string | null, fallback = "Нет подтверждения") {
  return value ? <time dateTime={value}>{moscow.format(new Date(value))}</time> : fallback;
}

function size(bytes: number) {
  if (bytes < 1024) return `${bytes} Б`;
  const unit = bytes < 1024 ** 2 ? 1 : bytes < 1024 ** 3 ? 2 : 3;
  const amount = (bytes / (1024 ** unit)).toFixed(1).replace(/\.0$/, "").replace(".", ",");
  return `${amount} ${["Б", "КБ", "МБ", "ГБ"][unit]}`;
}

function Card({ data, fresh }: { data: BackupHealthCard; fresh: boolean }) {
  const panel = data.role === "panel";
  const [title, description] = fresh ? descriptions[data.state] : [
    "Данные состояния устарели",
    "Сводка старше пяти минут или время сервера расходится с отметкой наблюдения. Проверьте службу сбора данных.",
  ];
  return <section className="panel" aria-labelledby={`backup-${data.role}`}>
    <div className="panel-header"><div>
      <h2 id={`backup-${data.role}`}>{panel ? "Панель и клиенты" : "Telegram-бот и продажи"}</h2>
      <p>{panel ? "Клиенты, подписки, программы и настройки панели" : "Клиенты бота, заказы, продавцы, расчёты и настройки"}</p>
    </div></div>
    <div className="operations-content">
      <p role="status"><strong className={fresh && data.state === "verified" ? "operations-good" : "operations-warning"}>{title}</strong></p>
      <p>{description}</p>
      <dl className="backup-evidence-list">
        <div><dt>Локальная копия создана</dt><dd>{when(data.local_at)}</dd></div>
        <div><dt>Локальная база проверена</dt><dd>{when(data.local_verified_at)}</dd></div>
        <div><dt>Последнее восстановление на втором сервере</dt><dd>{when(data.copied_at)}</dd></div>
        <div><dt>Проверка целостности хранилища</dt><dd>{when(data.audited_at)}</dd></div>
        <div><dt>Подтверждённых копий на втором сервере</dt><dd>{data.copies || "Нет подтверждения"}</dd></div>
        {data.size_bytes > 0 && <div><dt>Размер последней копии</dt><dd>{size(data.size_bytes)}</dd></div>}
        {data.tables > 0 && <div><dt>Таблиц в проверенной базе</dt><dd>{data.tables}</dd></div>}
        {fresh && <>
          <div><dt>Следующая локальная копия</dt><dd>{when(data.next_backup_at, "Время неизвестно")}</dd></div>
          <div><dt>Следующая проверка отправки</dt><dd>{when(data.next_copy_at, "Время неизвестно")}</dd></div>
        </>}
      </dl>
    </div>
  </section>;
}

export function BackupMonitor({ initial, checkedAt }: { initial: BackupHealth | null; checkedAt: number }) {
  const router = useRouter();
  const [at, setAt] = useState(checkedAt);
  const [pending, startTransition] = useTransition();
  const data = initial && backupHealthAt(initial, at);
  function refresh() {
    if (!pending) startTransition(() => router.refresh());
  }
  const poll = useEffectEvent(refresh);
  useEffect(() => watchBackupHealth(
    checkedAt, backupExpiryTimes(initial, checkedAt), setAt, () => poll(),
  ), [checkedAt, initial]);

  return <>
    <header className="page-header">
      <div><h1>Резервные копии</h1>
        <p>Время московское. Пока вкладка открыта, сводка проверяется раз в минуту.</p>
        {data && <p>Последняя сводка · {when(data.generated_at)}</p>}
      </div>
      <div className="plan-actions">
        <Link className="button ghost" href="/operations">Состояние системы</Link>
        <button className="button ghost" type="button" onClick={refresh} disabled={pending}>
          {pending ? "Обновление…" : "Обновить состояние"}
        </button>
      </div>
    </header>
    {!data ? <p className="alert error" role="alert">Сведения о резервных копиях недоступны. Проверьте службу наблюдения на сервере панели и обновите состояние.</p> : <>
      {!data.fresh && <p className="alert error" role="alert">Нет свежих данных наблюдения. Ниже показаны последние известные сведения.</p>}
      <div className="backup-comparison">{data.cards.map(card => <Card key={card.role} data={card} fresh={data.fresh} />)}</div>
    </>}
    <p className="plan-muted">Каждый сервер хранит последние 7 проверенных локальных копий. Второй сервер хранит не менее 7 зашифрованных копий, включая все копии за последние 7 дней, в пределах доступного места. Результат пробного запуска панели после восстановления смотрите в разделе «Состояние системы».</p>
  </>;
}
