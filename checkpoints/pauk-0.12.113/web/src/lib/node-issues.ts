import type { Lifecycle } from "@/lib/control-plane";

export type NodeIssue = { message: string; tone: "danger" | "warning" | "pending" };

export function nodeIssue(info: Lifecycle | null): NodeIssue | null {
  if (!info) return { tone: "warning", message: "Нет данных о состоянии" };
  if (info.state === "retired") return { tone: "pending", message: "Сервер выведен из сети" };
  if (info.state === "decommissioning") return { tone: "pending", message: "Сервер отключается" };
  if (info.state === "provisioning" || info.registered === false) {
    return { tone: "pending", message: "Ожидается первое подключение" };
  }
  if (!info.online || info.state === "offline") {
    return { tone: "danger", message: "Агент не выходит на связь" };
  }
  if (info.active_recovery || info.state === "recovering") {
    return { tone: "pending", message: "Идёт восстановление" };
  }
  if (info.latest_deployment_status === "applying") return { tone: "pending", message: "Применяется конфигурация" };
  if (info.desired_generation !== info.applied_generation) {
    return info.latest_deployment_status === "failed"
      ? { tone: "danger", message: "Ошибка применения конфигурации" }
      : { tone: "warning", message: "Конфигурация не применена" };
  }
  if (info.latest_deployment_status === "pending" || info.state === "updating") {
    return { tone: "pending", message: "Ожидается обновление" };
  }
  if (info.health_present === false) return { tone: "warning", message: "Нет отчёта о работе сервера" };
  if (!info.health_fresh) return { tone: "warning", message: "Данные проверки устарели" };
  if (!info.healthy || info.state === "degraded") return { tone: "danger", message: "Проверка работы не пройдена" };
  if (info.state !== "online") return { tone: "warning", message: "Неизвестное состояние сервера" };
  return null;
}

const priority = { danger: 0, warning: 1, pending: 2 } as const;

export function affectedNodes(items: (Lifecycle | null)[]) {
  // Retain original positions so a missing response never shifts a link to another node.
  return items.flatMap((info, index) => {
    const issue = nodeIssue(info);
    return issue ? [{ ...issue, index }] : [];
  }).sort((a, b) => priority[a.tone] - priority[b.tone] || a.index - b.index);
}
