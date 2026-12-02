import { Dialog } from "@base-ui/react/dialog";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Button,
  Card,
  CardBody,
  CardHead,
  Checkbox,
  ConfirmDialog,
  CopyValue,
  Count,
  DialogCancel,
  DialogLayout,
  DialogRoot,
  DialogShell,
  ExplainedStatus,
  Field,
  Nothing,
  Notice,
  SettingRow,
  SettlingRows,
  ShownOnce,
  Swap,
  TextField,
  useToast,
} from "linen";
import { Plus } from "lucide-react";
import { type FormEvent, useState } from "react";

import {
  type AccessToken,
  type AuthClient,
  authErrorMessage,
  type CreateTokenResult,
} from "./client";
import { authKeys, tokensQuery } from "./queries";

export interface AccessTokensPanelProps {
  client: AuthClient;
  /** Optional MCP connection card shown below the token list. */
  mcp?: {
    appName: string;
    endpoint: string;
    description: string;
  };
  readOnlyDescription?: string;
  fullAccessDescription?: string;
  formatTimestamp?: (epochSeconds: number) => string;
}

const DEFAULT_READ_ONLY = "Reads data and cannot make changes.";
const DEFAULT_FULL_ACCESS = "Acts as your account for both reads and changes.";

function defaultFormatTimestamp(epochSeconds: number): string {
  return new Date(epochSeconds * 1000).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

/** Drop-in personal access token management card and optional MCP card. */
export function AccessTokensPanel({
  client,
  mcp,
  readOnlyDescription = DEFAULT_READ_ONLY,
  fullAccessDescription = DEFAULT_FULL_ACCESS,
  formatTimestamp = defaultFormatTimestamp,
}: AccessTokensPanelProps) {
  const tokens = useQuery(tokensQuery(client));
  const [creating, setCreating] = useState(false);

  return (
    <>
      <Card>
        <CardHead
          title="Access tokens"
          aside={<Count>{tokens.data?.length}</Count>}
          description={
            <>
              Scripts and agents send a token instead of signing in, as{" "}
              <code className="font-mono text-xs">Authorization: Bearer</code> and the token. It
              acts as you until you revoke it; give each its own, so you can revoke one alone.
            </>
          }
        >
          <Button variant="primary" onClick={() => setCreating(true)}>
            <Plus aria-hidden="true" className="size-4" />
            New token
          </Button>
        </CardHead>
        {tokens.isPending && <Nothing>Reading tokens</Nothing>}
        {tokens.isError && (
          <CardBody>
            <Notice tone="danger" title={authErrorMessage(tokens.error)} />
          </CardBody>
        )}
        {tokens.data?.length === 0 && <Nothing>No tokens yet.</Nothing>}
        <SettlingRows scope={tokens.data === undefined ? undefined : "tokens"} marksArrivals>
          {tokens.data?.map((token) => (
            <TokenRow
              key={token.id}
              client={client}
              token={token}
              readOnlyDescription={readOnlyDescription}
              fullAccessDescription={fullAccessDescription}
              formatTimestamp={formatTimestamp}
            />
          ))}
        </SettlingRows>
      </Card>
      {mcp && <McpAgentsCard {...mcp} />}
      <NewTokenDialog
        client={client}
        open={creating}
        onOpenChange={setCreating}
        readOnlyDescription={readOnlyDescription}
        fullAccessDescription={fullAccessDescription}
      />
    </>
  );
}

function McpAgentsCard({
  appName,
  endpoint,
  description,
}: {
  appName: string;
  endpoint: string;
  description: string;
}) {
  const command = `claude mcp add --transport http ${appName} ${endpoint} --header "Authorization: Bearer <token>"`;
  return (
    <Card>
      <CardHead title="Agents" description={description} />
      <CardBody>
        <Field label="Address">
          <CopyValue label="MCP address" value={endpoint} />
        </Field>
        <Field
          label="Claude Code"
          hint="Put a token in place of <token>. A read-only token lets an agent read without making changes."
        >
          <CopyValue label="Claude Code command" value={command} />
        </Field>
      </CardBody>
    </Card>
  );
}

function NewTokenDialog({
  client,
  open,
  onOpenChange,
  readOnlyDescription,
  fullAccessDescription,
}: {
  client: AuthClient;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  readOnlyDescription: string;
  fullAccessDescription: string;
}) {
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const [readOnly, setReadOnly] = useState(false);
  const [created, setCreated] = useState<CreateTokenResult>();

  const create = useMutation({
    mutationFn: () => client.createToken({ name: name.trim(), readOnly }),
    onSuccess: (result) => {
      void queryClient.invalidateQueries({ queryKey: authKeys.tokens });
      setCreated(result);
    },
  });

  const change = (next: boolean) => {
    if (!next && create.isPending) return;
    onOpenChange(next);
    if (next) return;
    setName("");
    setReadOnly(false);
    setCreated(undefined);
    create.reset();
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (name.trim() && !create.isPending) create.mutate();
  };

  return (
    <DialogRoot open={open} onOpenChange={change}>
      <DialogShell open={open} width="30rem">
        <form onSubmit={submit}>
          <DialogLayout
            title={created ? `${created.token.name} is ready` : "New access token"}
            description="It works until you revoke it."
            actions={
              created ? (
                <Dialog.Close render={<Button variant="primary">Done</Button>} />
              ) : (
                <>
                  <DialogCancel />
                  <Button
                    type="submit"
                    variant="primary"
                    disabled={!name.trim() || create.isPending}
                  >
                    {create.isPending ? "Creating" : "Create token"}
                  </Button>
                </>
              )
            }
          >
            <Swap view={created ? "secret" : "form"} stepped>
              {created ? (
                <ShownOnce
                  title="Token"
                  description={
                    <>
                      Give it to the script or agent that will use it.{" "}
                      {created.token.readOnly ? readOnlyDescription : fullAccessDescription}
                    </>
                  }
                  label="Access token"
                  secret={created.secret}
                  copyLabel="Copy token"
                />
              ) : (
                <div className="flex flex-col gap-4">
                  <TextField
                    label="Name"
                    hint="What will hold it, so you know which to revoke."
                    value={name}
                    required
                    maxLength={64}
                    autoFocus
                    placeholder="Backup script"
                    onChange={(event) => setName(event.target.value)}
                  />
                  <Checkbox checked={readOnly} onCheckedChange={setReadOnly}>
                    <span className="grid">
                      Read only
                      <span className="text-xs text-text-secondary">{readOnlyDescription}</span>
                    </span>
                  </Checkbox>
                  {create.isError && <Notice tone="danger" title={authErrorMessage(create.error)} />}
                </div>
              )}
            </Swap>
          </DialogLayout>
        </form>
      </DialogShell>
    </DialogRoot>
  );
}

function TokenRow({
  client,
  token,
  readOnlyDescription,
  fullAccessDescription,
  formatTimestamp,
}: {
  client: AuthClient;
  token: AccessToken;
  readOnlyDescription: string;
  fullAccessDescription: string;
  formatTimestamp: (epochSeconds: number) => string;
}) {
  const queryClient = useQueryClient();
  const toast = useToast();
  const [confirming, setConfirming] = useState(false);

  const revoke = useMutation({
    mutationFn: () => client.revokeToken(token.id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: authKeys.tokens });
      toast.show({ text: `${token.name} revoked` });
    },
    onError: (error) =>
      toast.show({
        text: `${token.name} was not revoked. ${authErrorMessage(error)}`,
        sticky: true,
      }),
  });

  const label = token.readOnly ? "Read only" : "Full access";
  const description = token.readOnly ? readOnlyDescription : fullAccessDescription;

  return (
    <SettingRow
      title={
        <span className="flex flex-wrap items-center gap-2">
          {token.name}
          <ExplainedStatus description={description}>{label}</ExplainedStatus>
        </span>
      }
      description={
        <>
          Created {formatTimestamp(token.createdAt)},{" "}
          {token.lastUsedAt ? `last used ${formatTimestamp(token.lastUsedAt)}` : "never used"}
        </>
      }
    >
      <Button variant="destructive" disabled={revoke.isPending} onClick={() => setConfirming(true)}>
        {revoke.isPending ? "Revoking" : "Revoke"}
      </Button>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={`Revoke ${token.name}?`}
        description="Whatever uses it stops working at once. This cannot be undone."
        confirmLabel="Revoke"
        destructive
        onConfirm={() => revoke.mutateAsync().then(() => setConfirming(false))}
      />
    </SettingRow>
  );
}
