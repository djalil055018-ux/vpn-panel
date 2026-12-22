import type { Metadata } from "next";
import { enterWorkshop } from "@/app/workshop-actions";
import "./workshop.css";

export const workshopMetadata: Metadata = {
  title: "Микроцех — ремонт телефонов и ноутбуков",
  description: "Мастерская электроники. Как проходит диагностика, какие неисправности устраняем и что подготовить перед ремонтом.",
  icons: { icon: "/mark-workshop.svg" },
  robots: { index: false, follow: false },
};

const services = [
  ["Смартфоны", "Экраны, аккумуляторы и разъёмы", "M9 3h6a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2Zm2 15h2", "Если телефон быстро разряжается, сначала проверяем состояние батареи и ток зарядки. Если пропало изображение, проверяем шлейф и разъём дисплея."],
  ["Ноутбуки", "Питание, клавиатуры и охлаждение", "M4 16V6a1 1 0 0 1 1-1h14a1 1 0 0 1 1 1v10M2 16h20l-1 3H3l-1-3Zm8 0h4", "При перегреве проверяем вентилятор и радиатор. Если ноутбук не включается, начинаем с блока питания и разъёма. После ремонта проверяем работу под нагрузкой."],
  ["Платы", "Диагностика и пайка компонентов", "M6 6h12v12H6zM9 3v3m6-3v3m-6 12v3m6-3v3M3 9h3m-3 6h3m12-6h3m-3 6h3M10 10h4v4h-4z", "Под микроскопом осматриваем дорожки, разъёмы и места пайки. Проверяем цепи питания и выясняем, можно ли заменить отдельный компонент."],
] as const;

const questions = [
  ["Что подготовить перед ремонтом?", "Если устройство включается, сохраните важные фотографии и документы. Запишите, когда проявляется неисправность. При проблемах с зарядкой возьмите с собой кабель и адаптер."],
  ["Нужно ли сообщать пароль от устройства?", "Нет. Пароли от телефона, почты и облачных сервисов оставьте при себе. Если для проверки нужен разблокированный экран, откройте его самостоятельно."],
  ["Как узнать стоимость и срок?", "Они зависят от модели устройства, причины неисправности и наличия деталей. После диагностики мастер объясняет варианты ремонта и согласует стоимость до начала работ."],
];

function Icon({ d }: { d: string }) {
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d} /></svg>;
}

function Masthead({ staff }: { staff: boolean }) {
  return <header className="mc-head">
    <div className="mc-wrap mc-top">
      <a className="mc-logo" href="/" aria-label="Микроцех, главная"><span aria-hidden="true" />Микроцех</a>
      {!staff && <nav aria-label="Разделы мастерской"><a href="#service">Услуги</a><a href="#steps">Как работаем</a><a href="#questions">Вопросы</a></nav>}
      {staff ? <a href="/" className="mc-staff"><Icon d="M20 12H4m6-6-6 6 6 6" />На главную</a> :
        <a href="/login?access=1" className="mc-staff"><Icon d="M15 20h3a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2h-3M4 12h11m-5-5 5 5-5 5" />Для сотрудников</a>}
    </div>
  </header>;
}

function StaffForm({ notice }: { notice?: string }) {
  return <main className="mc-wrap mc-entry">
    <div className="mc-photo" role="img" aria-label="Рабочий стол мастера с инструментами и открытым смартфоном" />
    <div className="mc-inner">
      <p className="mc-kicker">Микроцех</p>
      <h1>Вход для сотрудников</h1>
      <p className="mc-lead">Введите логин и пароль мастерской.</p>
      {notice && (
        <p className="mc-warning" role="alert">
          {notice === "expired"
            ? "Время входа истекло. Войдите в мастерскую ещё раз."
            : notice === "wait"
              ? "Слишком много попыток. Подождите минуту и попробуйте снова."
              : "Войти не удалось. Проверьте логин и пароль."}
        </p>
      )}
      <form className="workshop-form" action={enterWorkshop}>
        <label>Логин<input type="text" name="workshop_user" autoComplete="section-workshop username" required maxLength={64} autoCapitalize="none" autoCorrect="off" spellCheck={false} autoFocus /></label>
        <label>Пароль<input type="password" name="workshop_password" autoComplete="section-workshop current-password" required maxLength={512} /></label>
        <button className="mc-main" type="submit">Войти<Icon d="M4 12h16m-6-6 6 6-6 6" /></button>
      </form>
    </div>
  </main>;
}

function WorkshopHome() {
  return <main className="mc-wrap">
    <section className="mc-hero">
      <div className="mc-intro">
        <p className="mc-kicker">Мастерская электроники</p>
        <h1>Ремонт<br />телефонов<br />и ноутбуков<span>.</span></h1>
        <p className="mc-lead">От замены экрана до пайки платы. Сначала находим причину поломки и согласуем стоимость ремонта.</p>
        <a href="#service" className="mc-main">Наши услуги<Icon d="M12 4v16m-6-6 6 6 6-6" /></a>
      </div>
      <div className="mc-photo" role="img" aria-label="Разобранный смартфон и инструменты на рабочем столе мастера" />
    </section>

    <section id="service" className="mc-area">
      <h2>Что ремонтируем</h2>
      <div className="mc-grid">
        {services.map(([title,subtitle,path,detail]) =>
          <details className="mc-service" key={title}>
            <summary><Icon d={path} /><span className="mc-toggle" aria-hidden="true" /><strong>{title}</strong><span>{subtitle}</span></summary>
            <p>{detail}</p>
          </details>)}
      </div>
    </section>

    <section id="steps" className="mc-area">
      <h2>Как работаем</h2>
      <ol className="mc-grid">
        {[["Диагностика","Проверяем устройство и определяем, что вышло из строя."], ["Согласование","Обсуждаем варианты ремонта, стоимость деталей и сроки."], ["Проверка","После ремонта тестируем устройство и показываем результат."]].map(([label, text], idx) =>
          <li key={label}><small>0{idx+1}</small><strong>{label}</strong><p>{text}</p></li>)}
      </ol>
    </section>
    <section id="questions" className="mc-area mc-questions">
      <h2>Частые вопросы</h2>
      <div>{questions.map(([label,text]) => <details key={label}>
        <summary>{label}<span className="mc-toggle" aria-hidden="true" /></summary>
        <p>{text}</p>
      </details>)}</div>
    </section>
  </main>;
}

export function WorkshopGate({ staff=false, notice }: { staff?: boolean; notice?: string }) {
  return <div data-workshop="public" className="mc">
    <Masthead staff={staff} />
    {staff ? <StaffForm notice={notice} /> : <WorkshopHome />}
    <footer className="mc-wrap mc-foot"><span>Микроцех · Сервис электроники</span>
      <a href={staff ? "/" : "/login?access=1"}>{staff ? "На главную" : "Для сотрудников"}</a>
    </footer>
  </div>;
}
