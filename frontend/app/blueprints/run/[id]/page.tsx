"use client";

import { Suspense } from "react";
import { useParams } from "next/navigation";
import { BlueprintRunWizard } from "@/components/BlueprintRunWizard";
import { Loading } from "@/components/ui/Loading";

function Wizard() {
  const params = useParams<{ id: string }>();
  return <BlueprintRunWizard runId={params?.id as string} />;
}

// useSearchParams (the wizard reads ?blueprint=) needs a Suspense boundary for the static build.
export default function BlueprintRunPage() {
  return <Suspense fallback={<Loading>…</Loading>}><Wizard /></Suspense>;
}
