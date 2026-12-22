"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { destroySession } from "@/lib/auth";
import { startWorkshop, verifyWorkshop } from "@/lib/workshop";

export async function enterWorkshop(form: FormData) {
  const user = form.get("workshop_user");
  const password = form.get("workshop_password");
  const result = typeof user === "string" && typeof password === "string"
    ? await verifyWorkshop(user.trim(), password)
    : "failed";
  if (result === "failed") redirect("/login?access=1&notice=invalid");
  if (result === "retry") redirect("/login?access=1&notice=wait");
  // A pre-existing panel cookie may never skip the second login.
  await destroySession();
  if (!startWorkshop(await cookies())) redirect("/login?access=1&notice=wait");
  redirect("/login");
}
