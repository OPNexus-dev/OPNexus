import { redirect } from "next/navigation";

export default function NewChangeStart() {
  redirect("/guarded-change/new/type");
}
