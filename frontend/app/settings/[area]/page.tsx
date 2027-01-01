"use client";

import { SettingsArea } from "@/components/settings/SettingsArea";
import { useParams } from "next/navigation";

export default function SettingsAreaPage() {
  const { area } = useParams<{ area: string }>();
  return <SettingsArea key={area} slug={area} />;
}
