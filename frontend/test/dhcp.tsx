import type { HostNetwork } from "@/lib/api";
import { DhcpFrame } from "@/components/network/DhcpFrame";
import { DhcpPanel } from "@/components/network/DhcpPanel";

// Netzwerk › DHCP the way the layout and the pages of Next put it together (1.47, A-16): the frame (service bar, overview, jump of a check) around one sub-page.
// A test that renders this has to mock `next/navigation` (`useRouter`), because the frame pushes the address of the page a check points at.
export function DhcpPage({ network, onChange = () => {}, readOnly = false, reloadKey = 0, sub }: { network: HostNetwork; onChange?: (c: never) => void; readOnly?: boolean; reloadKey?: number; sub?: string }) {
  return (
    <DhcpFrame network={network} onChange={onChange as never} readOnly={readOnly} reloadKey={reloadKey} sub={sub}>
      <DhcpPanel sub={sub} />
    </DhcpFrame>
  );
}
