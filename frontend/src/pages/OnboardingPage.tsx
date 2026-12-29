import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Loader2, LogOut, ShieldCheck } from "lucide-react";
import { api, describeApiError, endpoints } from "@/lib/api";
import { useAuthStore } from "@/store/auth";
import { useAccess } from "@/components/Access/AccessContext";
import { MfaEnrolment } from "@/components/Auth/MfaEnrolment";
import { isOidcSession, OidcEnrollment } from "@/components/Access/OidcContinuation";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { InitialScanResult, QuickOnboardResponse } from "@/types/api";
import { toast } from "@/components/ui/use-toast";

/**
 * The page that puts a credential in order, and the only one reachable while one
 * is out of order (see app/api/deps.py).
 *
 * Two situations land here, and they can arrive together:
 *
 * * **A password somebody else chose.** An administrator created the account or
 *   reset it, so the password is in a chat message, a ticket or a shell history.
 *   The account holder replaces it with one only they know.
 * * **A second factor that was removed for this account.** Recovery must not be a
 *   downgrade, so the factor is enrolled again before anything else opens.
 * * **A second factor this installation requires and this account does not have.**
 *   `REQUIRE_MFA_FOR_ADMINS` applies to administrator accounts, and the API
 *   computes it per response (`mfa_required_by_policy`) instead of storing it on
 *   the account, because it is a property of the deployment. It is the same gate
 *   as the other two: while it is set, nothing but the enrolment endpoints opens,
 *   so it is the first sign-in that asks for a factor rather than the first admin
 *   page.
 *
 * The order is the server's, not the page's: the enrolment endpoints re-check the
 * password, so while a temporary one is in force they are refused. Replacing the
 * password first is therefore the only sequence that works — and the only one that
 * makes sense, since the factor would otherwise be bound to a credential its owner
 * is about to discard.
 */
export default function OnboardingPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const user = useAuthStore((s) => s.user);
  const access = useAccess();
  const oidc = useAuthStore(s=>isOidcSession(s.token));
  const legacySetup = access.kind === "inactive" || (access.kind === "ready" && access.profile.mode === "legacy");
  const setUser = useAuthStore((s) => s.setUser);
  const setSession = useAuthStore((s) => s.setSession);
  const logout = useAuthStore((s) => s.logout);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [quickDomain, setQuickDomain] = useState("");
  const [quickBrand, setQuickBrand] = useState("");
  const [quickKeyword, setQuickKeyword] = useState("");
  const [quickBusy, setQuickBusy] = useState(false);
  const [initialScan, setInitialScan] = useState(true);

  type SetupSummary = { id?: string; domain: string; outcomes: InitialScanResult[] };
  const summaryKey = ["last-quick-setup", user?.id];
  const { data: summary, isError: historyUnavailable, refetch } = useQuery<SetupSummary | null>({
    queryKey: summaryKey,
    enabled: legacySetup && !!user && (user.role === "admin" || user.role === "analyst") &&
      !user.must_change_password && !user.must_enrol_mfa && !user.mfa_required_by_policy,
    queryFn: async () => {
      const history = await endpoints.latestSetup();
      return history.primary_domain ? {
        id: history.setup_id ?? undefined, domain: history.primary_domain, outcomes: history.scan_results,
      } : null;
    },
    retry: false,
    refetchInterval: (query) => query.state.data?.outcomes.some(row =>
      row.status === "queued" && (!row.job_status || ["pending", "running"].includes(row.job_status))
    ) ? 10000 : false,
  });
  const outcomes = summary?.outcomes;
  const retry = async (row: InitialScanResult) => {
    setQuickBusy(true);
    try {
      await queryClient.cancelQueries({ queryKey: summaryKey });
      const result = await endpoints.scanModule(row.module, row.connector ?? undefined, summary?.id);
      const updated = (result.sources ?? []).map(source => ({
        module: row.module, connector: source.connector, status: source.status,
        job_ids: source.job_ids ?? [],
      }));
      if (updated.length && summary) {
        queryClient.setQueryData(summaryKey, {
          ...summary, outcomes: summary.outcomes.flatMap(item => item === row ? updated : [item]),
        });
      }
    } catch {
      toast({ variant: "destructive", title: "Retry unavailable", description: "Check source availability and approval in Settings." });
    } finally {
      setQuickBusy(false);
    }
  };

  const handleQuickOnboard = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = quickDomain.trim();
    if (!cleaned) return;
    setQuickBusy(true);
    try {
      await queryClient.cancelQueries({ queryKey: summaryKey });
      const res = await api.post<QuickOnboardResponse>(
        "/assets/quick-onboard",
        {
          primary_domain: cleaned,
          trigger_initial_scan: initialScan,
          brand_name: quickBrand.trim() || undefined,
          keyword_domain: quickKeyword.trim() || undefined,
        }
      );
      queryClient.setQueryData<SetupSummary>(summaryKey, {
        id: res.data.setup_id, domain: res.data.primary_domain || cleaned, outcomes: res.data.scan_results ?? [],
      });
      void queryClient.invalidateQueries({ queryKey: ["assets"] });
    } catch (err) {
      toast({
        variant: "destructive",
        title: "Quick setup failed",
        description: describeApiError(err, "Could not register monitoring assets."),
      });
    } finally {
      setQuickBusy(false);
    }
  };

  // The authoritative flags. The store's copy can predate an administrator's
  // reset — that is exactly the case where the API starts refusing a session that
  // believes it has nothing pending — and this endpoint is reachable while the
  // gate is up, so it is also what corrects the store.
  const me = useQuery({ queryKey: ["auth-me"], queryFn: endpoints.me });

  useEffect(() => {
    if (me.data) setUser(me.data);
  }, [me.data, setUser]);

  const hasPendingCredentialStep =
    user?.must_change_password === true ||
    user?.must_enrol_mfa === true ||
    user?.mfa_required_by_policy === true;

  const skipGuestSetup = user?.is_demo_guest === true && !hasPendingCredentialStep;
  useEffect(() => {
    if (!legacySetup && me.data && !me.data.must_change_password && !me.data.must_enrol_mfa && !me.data.mfa_required_by_policy) navigate("/dashboard", {replace:true});
  }, [legacySetup, me.data, navigate]);
  useEffect(() => {
    if (skipGuestSetup && me.data?.is_demo_guest && !me.data.must_change_password &&
        !me.data.must_enrol_mfa && !me.data.mfa_required_by_policy) {
      navigate("/dashboard", { replace: true });
    }
  }, [skipGuestSetup, me.data, navigate]);

  useEffect(() => {
    document.title = hasPendingCredentialStep
      ? "Account Setup · OpenDRP"
      : "Quick-Start · OpenDRP";
  }, [hasPendingCredentialStep]);

  const changePassword = useMutation({
    mutationFn: () => endpoints.changePassword(currentPassword, newPassword),
    onSuccess: (data) => {
      // The API rotates the session with the password: the old refresh cookie was
      // just revoked, so keeping the old token would break the next request.
      setSession(data);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setFormError(null);
      // `/auth/me` answered before this change, and the answer is cached: leaving it
      // there would let a return to this page within the cache's lifetime restore
      // the account's *old* flags into the store and re-open a step that is done.
      void queryClient.invalidateQueries({ queryKey: ["auth-me"] });
      toast({
        title: "Password changed",
        description: "Your other sessions were signed out. Keep this one — it is the only one left.",
      });
      // Straight into the platform when nothing else is owed, so finishing the
      // flow is one action rather than one action plus a click. A factor is owed
      // whenever the account was cleared for one (`must_enrol_mfa`) or the
      // deployment requires one and this account has none — the API computes the
      // latter on the user it just returned, so the page does not have to guess.
      if (data.user.must_enrol_mfa !== true && data.user.mfa_required_by_policy !== true) {
        const canOnboard = legacySetup && (data.user.role === "admin" || data.user.role === "analyst");
        if (canOnboard && typeof endpoints.listAssets === "function") {
          Promise.resolve(endpoints.listAssets({ page: 1, size: 1 }))
            .then((res) => {
              if (!res || (res.total ?? 1) > 0) {
                navigate("/dashboard", { replace: true });
              }
            })
            .catch(() => {
              navigate("/dashboard", { replace: true });
            });
        } else {
          navigate("/dashboard", { replace: true });
        }
      }
    },
    onError: (error) => {
      setFormError(describeApiError(error, "Could not change the password."));
    },
  });

  if (!user) {
    return null;
  }

  const passwordPending = user.must_change_password === true;
  const mfaPending = user.must_enrol_mfa === true;
  // The deployment policy is not a flag on the account: the API computes it from
  // the installation's setting and whether this account has a factor, and it is
  // therefore already true on the response that signed this session in. Which of
  // the two reasons applies only changes what the step explains — never whether
  // a factor has to be enrolled.
  const policyMfa = user.mfa_required_by_policy === true;
  const mfaStep = mfaPending || policyMfa;
  // Until the flags are known, neither step can be chosen: rendering "nothing
  // pending" and then asking for a password a moment later is worse than waiting.
  const resolving = me.isLoading && !passwordPending && !mfaPending && !policyMfa;

  const submitPassword = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!currentPassword) {
      setFormError("Enter the password you signed in with.");
      return;
    }
    if (newPassword.length < 12) {
      setFormError("The new password must be at least 12 characters long.");
      return;
    }
    if (!/[A-Z]/.test(newPassword)) {
      setFormError("The new password must contain at least one uppercase letter (A-Z).");
      return;
    }
    if (!/[0-9]/.test(newPassword)) {
      setFormError("The new password must contain at least one digit (0-9).");
      return;
    }
    if (newPassword !== confirmPassword) {
      setFormError("The two new passwords do not match.");
      return;
    }
    if (newPassword === currentPassword) {
      setFormError("The new password must be different from the current one.");
      return;
    }
    changePassword.mutate();
  };

  const finishMfaStep = async () => {
    // The flag clears server-side when the code verifies; the store has to be
    // told, or the route guard would send this account straight back here.
    try {
      const fresh = await endpoints.me();
      setUser(fresh);
    } catch {
      // The next request re-reads it anyway; failing to refresh must not strand
      // the operator on a page whose work is done.
    }
    toast({
      title: "Account ready",
      description: "Your credentials are in order. Welcome to the platform.",
    });
    const canOnboard = legacySetup && (user?.role === "admin" || user?.role === "analyst");
    if (canOnboard && typeof endpoints.listAssets === "function") {
      try {
        const res = await endpoints.listAssets({ page: 1, size: 1 });
        if (res && res.total === 0) {
          return;
        }
      } catch {
        // Fall through to dashboard if asset count check fails.
      }
    }
    navigate("/dashboard", { replace: true });
  };

  const signOut = () => {
    logout();
    navigate("/login", { replace: true });
  };

  if (skipGuestSetup) {
    return me.isError ? (
      <div className="p-6" role="alert">
        Could not check account requirements.
        <Button onClick={() => me.refetch()}>Retry</Button>
        <Button variant="ghost" onClick={signOut}>Sign out</Button>
      </div>
    ) : <p className="p-6" role="status">Checking account requirements…</p>;
  }

  return (
    <div className="min-h-screen bg-background flex items-center justify-center p-4">
      <div className="w-full max-w-2xl space-y-6">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
              <KeyRound className="w-6 h-6 text-primary" />
              {passwordPending || mfaStep
                ? "Your account needs one step"
                : "Quick-Start Monitoring"}
            </h1>
            <p className="text-sm text-muted-foreground mt-1">
              {passwordPending || mfaStep
                ? `${user.email} · the rest of the platform opens as soon as this is done`
                : `${user.email} · register your primary domain and launch initial monitoring`}
            </p>
          </div>
          <Button variant="ghost" onClick={signOut}>
            <LogOut className="w-4 h-4 mr-2" />
            Sign out
          </Button>
        </div>

        {resolving ? (
          <Card>
            <CardContent className="flex items-center gap-2 py-8 text-sm text-muted-foreground">
              <Loader2 className="w-4 h-4 animate-spin" /> Checking what this account still owes...
            </CardContent>
          </Card>
        ) : passwordPending ? (
          <Card>
            <CardHeader>
              <CardTitle as="h2" className="text-lg">
                Choose your own password
              </CardTitle>
              <CardDescription>
                The password you signed in with was set for you — by the installation wizard, the
                administrator CLI, or an administrator resetting it. Whoever typed it still knows it,
                so it stops working for you here.
              </CardDescription>
            </CardHeader>
            <CardContent>
              {/* noValidate: the messages belong in the product language and in one
                  place, not in OS-language browser bubbles. */}
              <form onSubmit={submitPassword} noValidate className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="current-password">Current (temporary) password</Label>
                  <Input
                    id="current-password"
                    type="password"
                    autoComplete="current-password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    disabled={changePassword.isPending}
                    autoFocus
                  />
                </div>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="new-password">New password</Label>
                    <Input
                      id="new-password"
                      type="password"
                      autoComplete="new-password"
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      disabled={changePassword.isPending}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="confirm-password">Repeat new password</Label>
                    <Input
                      id="confirm-password"
                      type="password"
                      autoComplete="new-password"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      disabled={changePassword.isPending}
                    />
                  </div>
                </div>
                <p className="text-xs text-muted-foreground">
                  At least 12 characters, with one uppercase letter and one digit. Changing the
                  password signs out every other session of this account.
                </p>
                {formError && <p className="text-sm text-destructive">{formError}</p>}
                <Button type="submit" disabled={changePassword.isPending}>
                  {changePassword.isPending && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
                  Save new password
                </Button>
              </form>
              <p className="text-xs text-muted-foreground mt-4">
                Do not have the temporary password? It has to come from whoever reset the account:
                ask your administrator to reset it again and tell you the value, then sign in with
                that one to choose your own here.
              </p>
            </CardContent>
          </Card>
        ) : mfaStep ? (
          <Card>
            <CardHeader>
              <CardTitle as="h2" className="text-lg flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-primary" />
                Enrol an authenticator app
              </CardTitle>
              <CardDescription>
                {mfaPending
                  ? "The second factor on this account was cleared for you — a lost device, or an administrator resetting it. A new one is required before the rest of the platform opens, so a recovery never leaves the account weaker than it was."
                  : "This installation requires administrators to use an authenticator app. Enrol one here to reach the rest of the platform."}
              </CardDescription>
            </CardHeader>
            <CardContent>
              {access.kind !== "inactive" && oidc ? <OidcEnrollment/> : <MfaEnrolment onEnrolled={finishMfaStep} autoFocusCode />}
            </CardContent>
          </Card>
        ) : (
          <div className="space-y-4">
            {legacySetup && (user.role === "admin" || user.role === "analyst") && (
              <Card>
                <CardHeader>
                  <CardTitle as="h2" className="text-lg">
                    2-Minute Quick-Start Monitoring
                  </CardTitle>
                  <CardDescription>
                    Enter your primary company domain to register your domain, brand name, and
                    combosquatting keyword in one step.
                  </CardDescription>
                </CardHeader>
                <CardContent>
                  <form onSubmit={handleQuickOnboard} className="space-y-3">
                    <div className="space-y-1">
                      <Label htmlFor="quick-domain">Primary company domain</Label>
                      <Input
                        id="quick-domain"
                        placeholder="example.com"
                        value={quickDomain}
                        onChange={(e) => setQuickDomain(e.target.value)}
                        disabled={quickBusy}
                      />
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div className="space-y-1">
                        <Label htmlFor="quick-brand">Brand name (optional)</Label>
                        <Input
                          id="quick-brand"
                          placeholder="Auto-suggested from domain"
                          value={quickBrand}
                          onChange={(e) => setQuickBrand(e.target.value)}
                          disabled={quickBusy}
                        />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor="quick-keyword">Domain keyword (optional)</Label>
                        <Input
                          id="quick-keyword"
                          placeholder="Auto-suggested from domain"
                          value={quickKeyword}
                          onChange={(e) => setQuickKeyword(e.target.value)}
                          disabled={quickBusy}
                        />
                      </div>
                    </div>
                    <label className="flex items-center gap-2 text-sm">
                      <input type="checkbox" checked={initialScan} disabled={quickBusy}
                        onChange={event => setInitialScan(event.target.checked)} />
                      Start initial scans for new assets
                    </label>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button type="submit" disabled={quickBusy || !quickDomain.trim()}>
                        {quickBusy && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
                        {initialScan ? "Start Monitoring" : "Save assets"}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        onClick={() => navigate("/dashboard", { replace: true })}
                      >
                        Back to Dashboard
                      </Button>
                    </div>
                  </form>
                  {historyUnavailable && (
                    <p role="alert">Setup history is unavailable. Check Jobs before starting another scan.</p>
                  )}
                  {summary && outcomes && (
                    <section className="mt-4 space-y-2 rounded border p-3 text-sm" aria-live="polite">
                      <div className="flex items-center justify-between gap-2">
                        <p>Last setup for {summary.domain}</p>
                        <Button type="button" variant="outline" size="sm" disabled={quickBusy} onClick={() => void refetch()}>
                          Refresh status
                        </Button>
                      </div>
                      <h3 className="font-medium">
                        {!outcomes.some(row => row.status === "queued")
                          ? "Assets saved. No initial scans queued."
                          : outcomes.some(row => row.status !== "queued")
                            ? "Some sources did not start."
                            : "Initial scans queued."}
                      </h3>
                      <p>{outcomes.every(row => row.status === "skipped")
                        ? "You chose to save assets only. Start a scan from a module when ready."
                        : outcomes.every(row => row.status === "existing")
                          ? "These assets already exist. Review previous scans in Jobs."
                          : "Check Jobs for completed results. Review unavailable sources in Settings."}
                        {" "}A queued job does not confirm coverage of this domain.</p>
                      {outcomes.map(row => (
                        <div key={row.module + "/" + row.connector} className="flex items-center justify-between gap-2">
                          <div>
                            <span>{row.connector || row.module} · {(row.job_status || row.status).replaceAll("_", " ")}</span>
                            <p className="text-xs text-muted-foreground">
                              {row.coverage === "checked" ? "Domain checked by this source" : "Domain coverage unknown"}
                            </p>
                          </div>
                          {(!["queued", "skipped", "existing", "disabled"].includes(row.status) ||
                            ["error", "partial", "cancelled", "skipped"].includes(row.job_status || "")) && (
                            <Button type="button" size="sm" variant="outline" disabled={quickBusy}
                              onClick={() => retry(row)}>Retry {row.connector || row.module}</Button>
                          )}
                        </div>
                      ))}
                    </section>
                  )}
                </CardContent>
              </Card>
            )}

            <Card>
              <CardHeader>
                <CardTitle as="h2" className="text-base">
                  Nothing is pending
                </CardTitle>
                <CardDescription>
                  This account has no password change waiting and no factor to enrol. Voluntary
                  security changes stay on My security.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <Button variant="outline" onClick={() => navigate("/dashboard", { replace: true })}>
                  Continue to the platform
                </Button>
              </CardContent>
            </Card>
          </div>
        )}
      </div>
    </div>
  );
}
