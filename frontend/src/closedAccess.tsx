// Separate entry for an isolated installation with the access API attached.
import { mount } from "./bootstrap";
import { accessHttp } from "./lib/accessHttp";

import { relayClosedOidcCallback } from "./components/Access/OidcContinuation";

import { LegacyConfirmation } from "./components/Access/LegacyConfirmation";

import { ServicePanel } from "./components/Access/ServicePanel";
import { Operations } from "./components/Access/Operations";

import { CustomerWorkspace } from "./components/Access/CustomerWorkspace";

if (!relayClosedOidcCallback()) {
  if (import.meta.env.VITE_CUSTOMER_WORKSPACE === "1") mount(undefined, undefined, <CustomerWorkspace />);
  else mount(accessHttp, <><LegacyConfirmation /><ServicePanel /><Operations /></>);
}
