import { screen, waitFor } from "@testing-library/react";
import { expect } from "vitest";

/**
 * The preview button of NetworkChangeModal is there from the first render, disabled until the firewall has answered: finding it does
 * not mean that the form is filled. On a loaded machine a test then clicked the disabled button or read an empty form. This waits until
 * the "loading" line of the form is gone.
 */
export async function networkFormReady(): Promise<HTMLElement> {
  const button = await screen.findByRole("button", { name: "network.change.toPreview" });
  await waitFor(() => expect(screen.queryByText("common.loading")).toBeNull());
  return button;
}
