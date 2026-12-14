import { Bell, Mail, Send, Send as SendIcon } from "lucide-react";
import type { UseFormReturn } from "react-hook-form";
import type { TelegramChatValidationResponse } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  FormControl,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";

export function AlertChannelsCard({
  form,
  usersBrief,
  telegramValidation,
  setTelegramValidation,
  validateTgPending,
  testTgPending,
  testWebhookPending,
  savePending,
  onValidateTelegram,
  onTestTelegram,
  onTestWebhook,
}: {
  form: UseFormReturn<any>;
  usersBrief: Array<{ id: string; email: string; role: string }>;
  telegramValidation: TelegramChatValidationResponse | null;
  setTelegramValidation: (value: TelegramChatValidationResponse | null) => void;
  validateTgPending: boolean;
  testTgPending: boolean;
  testWebhookPending: boolean;
  savePending: boolean;
  onValidateTelegram: () => void;
  onTestTelegram: () => void;
  onTestWebhook: () => void;
}) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base flex items-center gap-2">
          <Bell className="w-4 h-4 text-primary" />
          Alert channels
        </CardTitle>
        <CardDescription>
          When a scan discovers something new, alerts are sent to the enabled channels
          below.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {/* --- Email alerts --- */}
        <div className="rounded-lg border p-4 space-y-3">
          <FormField
            control={form.control}
            name="email_alerts_enabled"
            render={({ field }) => (
              <FormItem className="flex flex-row items-center justify-between">
                <FormLabel className="!mb-0 font-medium">Email alerts</FormLabel>
                <FormControl>
                  <Switch
                    checked={!!field.value}
                    onCheckedChange={field.onChange}
                    aria-label="Enable email alerts"
                  />
                </FormControl>
              </FormItem>
            )}
          />
          {form.watch("email_alerts_enabled") && (
            <div className="space-y-3 pt-1">
              <div>
                <Label className="text-xs text-muted-foreground">
                  Recipients (platform users)
                </Label>
                <FormField
                  control={form.control}
                  name="alert_email_user_ids"
                  render={({ field }) => (
                    <div className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {usersBrief.map((u) => {
                        const checked = (field.value || []).includes(u.id);
                        return (
                          <label
                            key={u.id}
                            className="flex items-center gap-2 rounded-md border px-3 py-2 text-sm cursor-pointer hover:bg-accent/40"
                          >
                            <input
                              type="checkbox"
                              className="accent-[hsl(var(--primary))]"
                              checked={checked}
                              onChange={(e) => {
                                const cur = field.value || [];
                                field.onChange(
                                  e.target.checked
                                    ? [...cur, u.id]
                                    : cur.filter((id: string) => id !== u.id),
                                );
                              }}
                            />
                            <span className="truncate font-mono text-xs">{u.email}</span>
                            <Badge variant="outline" className="ml-auto text-[10px] shrink-0">
                              {u.role}
                            </Badge>
                          </label>
                        );
                      })}
                      {usersBrief.length === 0 && (
                        <span className="text-xs text-muted-foreground">
                          No active users found.
                        </span>
                      )}
                    </div>
                  )}
                />
              </div>
              <FormField
                control={form.control}
                name="alert_recipient_email"
                render={({ field }) => (
                  <FormItem>
                    <FormLabel>Additional recipient (optional)</FormLabel>
                    {Boolean(field.value) && (
                      <p className="text-xs text-muted-foreground">
                        Existing value is masked. Replace the mask only when changing it;
                        leave it unchanged to keep the current address.
                      </p>
                    )}
                    <FormControl>
                      <Input {...field} type="email" placeholder="soc@example.com" />
                    </FormControl>
                    <FormMessage />
                  </FormItem>
                )}
              />
            </div>
          )}
        </div>

        {/* --- Telegram alerts --- */}
        <div className="rounded-lg border p-4 space-y-3">
          <FormField
            control={form.control}
            name="telegram_alerts_enabled"
            render={({ field }) => (
              <FormItem className="flex flex-row items-center justify-between">
                <FormLabel className="!mb-0 font-medium">Telegram alerts</FormLabel>
                <FormControl>
                  <Switch
                    checked={!!field.value}
                    onCheckedChange={field.onChange}
                    aria-label="Enable telegram alerts"
                  />
                </FormControl>
              </FormItem>
            )}
          />
          <div className="space-y-3 pt-1">
            {!form.watch("telegram_alerts_enabled") && (
              <p className="text-xs text-muted-foreground">
                Configure bot credentials below, then enable Telegram alerts above to
                start delivering notifications.
              </p>
            )}
            <FormField
              control={form.control}
              name="telegram_chat_ids"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Chat IDs (one per line)</FormLabel>
                  <FormControl>
                    <Textarea
                      rows={3}
                      {...field}
                      onChange={(event) => {
                        setTelegramValidation(null);
                        field.onChange(event);
                      }}
                      placeholder={"-100123456789\n@soc_channel"}
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="telegram_bot_token"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Bot token</FormLabel>
                  <FormControl>
                    <Input
                      {...field}
                      type="password"
                      autoComplete="off"
                      onChange={(event) => {
                        setTelegramValidation(null);
                        field.onChange(event);
                      }}
                      placeholder="123456:ABC-DEF..."
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            {telegramValidation && (
              <div className="space-y-1 rounded-md border p-3 text-xs">
                <div className="font-medium">
                  Telegram chat validation: {telegramValidation.valid}/
                  {telegramValidation.total} accessible
                </div>
                {telegramValidation.results.map((result) => (
                  <div
                    key={result.chat_id}
                    className={result.ok ? "text-emerald-600" : "text-destructive"}
                  >
                    {result.ok ? "✓" : "✗"}{" "}
                    <span className="font-mono">{result.chat_id}</span> —{" "}
                    {result.ok
                      ? `${result.chat_type || "chat"} is accessible`
                      : result.error}
                  </div>
                ))}
              </div>
            )}
            <div className="flex justify-end gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={validateTgPending || savePending || testTgPending}
                onClick={onValidateTelegram}
              >
                {validateTgPending ? "Validating..." : "Validate chat IDs"}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={testTgPending || savePending || validateTgPending}
                onClick={onTestTelegram}
              >
                <SendIcon className="w-3.5 h-3.5 mr-2" />
                {testTgPending ? "Sending..." : "Send test message"}
              </Button>
            </div>
          </div>
        </div>

        {/* --- Webhook / Slack / Teams / Discord alerts --- */}
        <div className="rounded-lg border p-4 space-y-3">
          <FormField
            control={form.control}
            name="webhook_alerts_enabled"
            render={({ field }) => (
              <FormItem className="flex flex-row items-center justify-between">
                <FormLabel className="!mb-0 font-medium">
                  Webhook / Slack / MS Teams / Discord alerts
                </FormLabel>
                <FormControl>
                  <Switch
                    checked={!!field.value}
                    onCheckedChange={field.onChange}
                    aria-label="Enable webhook alerts"
                  />
                </FormControl>
              </FormItem>
            )}
          />
          <div className="space-y-3 pt-1">
            {!form.watch("webhook_alerts_enabled") && (
              <p className="text-xs text-muted-foreground">
                Send signed JSON or formatted Slack / MS Teams / Discord cards for new
                findings and confirmed verdicts.
              </p>
            )}
            <FormField
              control={form.control}
              name="webhook_format"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Payload format</FormLabel>
                  <FormControl>
                    <select
                      aria-label="Webhook payload format"
                      className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm"
                      value={field.value}
                      onChange={field.onChange}
                    >
                      <option value="generic_json">Generic JSON (HMAC-SHA256)</option>
                      <option value="slack">Slack (Block Kit)</option>
                      <option value="teams">Microsoft Teams (Adaptive Card)</option>
                      <option value="discord">Discord (Embed)</option>
                    </select>
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="webhook_url"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>Webhook URL</FormLabel>
                  <FormControl>
                    <Input
                      {...field}
                      type="password"
                      autoComplete="off"
                      placeholder="https://hooks.slack.com/services/..."
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <FormField
              control={form.control}
              name="webhook_secret"
              render={({ field }) => (
                <FormItem>
                  <FormLabel>HMAC signing secret (optional)</FormLabel>
                  <FormControl>
                    <Input
                      {...field}
                      type="password"
                      autoComplete="off"
                      placeholder="Signs X-OpenDRP-Signature-256 header"
                    />
                  </FormControl>
                  <FormMessage />
                </FormItem>
              )}
            />
            <div className="flex justify-end">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={testWebhookPending || savePending}
                onClick={onTestWebhook}
              >
                <SendIcon className="w-3.5 h-3.5 mr-2" />
                {testWebhookPending ? "Sending..." : "Send test webhook"}
              </Button>
            </div>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

export function SmtpOutboundCard({
  form,
  testTo,
  setTestTo,
  testMailPending,
  savePending,
  onTestEmail,
}: {
  form: UseFormReturn<any>;
  testTo: string;
  setTestTo: (value: string) => void;
  testMailPending: boolean;
  savePending: boolean;
  onTestEmail: () => void;
}) {
  return (
    <Card>
      <CardHeader className="pb-3">
        <CardTitle className="text-base flex items-center gap-2">
          <Mail className="w-4 h-4 text-primary" />
          SMTP (outbound email)
        </CardTitle>
        <CardDescription>
          Outbound transport for email alert delivery. The security mode is explicit;
          port 465 no longer silently changes the transport. Plain SMTP should only be
          used for a trusted internal relay.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <FormField
            control={form.control}
            name="smtp_host"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Host</FormLabel>
                <FormControl>
                  <Input {...field} placeholder="smtp.example.com" />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="smtp_port"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Port</FormLabel>
                <FormControl>
                  <Input
                    {...field}
                    value={field.value ?? ""}
                    type="number"
                    min={1}
                    max={65535}
                    placeholder="587"
                  />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="smtp_security_mode"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Security</FormLabel>
                <Select value={field.value} onValueChange={field.onChange}>
                  <FormControl>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                  </FormControl>
                  <SelectContent>
                    <SelectItem value="starttls">STARTTLS (recommended)</SelectItem>
                    <SelectItem value="ssl">Implicit TLS (SMTPS)</SelectItem>
                    <SelectItem value="plain">
                      Plain SMTP (internal relay only)
                    </SelectItem>
                  </SelectContent>
                </Select>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="smtp_user"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Username</FormLabel>
                <FormControl>
                  <Input {...field} placeholder="smtp-user" />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="smtp_password"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Password</FormLabel>
                <FormControl>
                  <Input {...field} type="password" autoComplete="new-password" />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="smtp_from_email"
            render={({ field }) => (
              <FormItem className="md:col-span-2">
                <FormLabel>From address</FormLabel>
                {Boolean(field.value) && (
                  <p className="text-xs text-muted-foreground">
                    Existing value is masked. Replace the mask only when changing it;
                    leave it unchanged to keep the current address.
                  </p>
                )}
                <FormControl>
                  <Input
                    {...field}
                    type="email"
                    placeholder="noreply@opendrp.example.com"
                  />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
        </div>

        <Separator />

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <Label htmlFor="test-email" className="!mb-0 whitespace-nowrap">
              Send test to
            </Label>
            <Input
              id="test-email"
              type="email"
              className="sm:max-w-xs"
              placeholder="leave empty for default recipient"
              value={testTo}
              onChange={(e) => setTestTo(e.target.value)}
            />
          </div>
          <Button
            type="button"
            variant="outline"
            disabled={testMailPending || savePending}
            onClick={onTestEmail}
          >
            <Send className="w-4 h-4 mr-2" />
            Send test email
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
