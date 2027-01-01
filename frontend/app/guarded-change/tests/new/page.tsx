import { redirect } from "next/navigation";

export default function NewTestStart() {
  redirect("/guarded-change/tests/new/interface");
}
