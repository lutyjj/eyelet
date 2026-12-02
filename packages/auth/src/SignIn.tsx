import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { arrive, Button, buttonClass, classes, Notice, TextField } from "linen";
import { m } from "motion/react";
import { type FormEvent, type ReactNode, useState } from "react";

import { type Account, type AuthClient, authErrorMessage } from "./client";
import { authKeys, signInOptionsQuery } from "./queries";

const PROVIDER_ERRORS: Record<string, string> = {
  refused: "The sign-in provider refused the sign-in.",
  unavailable: "The sign-in provider could not be reached. Try again in a moment.",
};

export interface SignInPageProps {
  client: AuthClient;
  header: ReactNode;
  signInError?: string | null;
  onSignedIn: (account: Account) => void;
}

/** Drop-in sign-in and first-account setup screen built on `linen`. */
export function SignInPage({ client, header, signInError, onSignedIn }: SignInPageProps) {
  const options = useQuery(signInOptionsQuery(client));
  const queryClient = useQueryClient();

  const handleSignedIn = (account: Account) => {
    queryClient.setQueryData(authKeys.account, account);
    void queryClient.invalidateQueries({ queryKey: authKeys.options });
    onSignedIn(account);
  };

  return (
    <main className="grid min-h-dvh place-items-center px-4 py-8">
      <m.div
        {...arrive()}
        className="grid w-full max-w-sm gap-4 rounded-dialog border border-border bg-surface p-5"
      >
        <header>{header}</header>
        {options.isPending && <p className="text-sm text-text-muted">Reading the server</p>}
        {options.isError && <Notice tone="danger" title={authErrorMessage(options.error)} />}
        {options.data && (
          <div className="grid gap-4">
            {signInError && (
              <Notice
                tone="danger"
                title={PROVIDER_ERRORS[signInError] ?? "Signing in did not finish. Try again."}
              />
            )}
            {options.data.password &&
              (options.data.firstAccount ? (
                <FirstAccountForm client={client} onSignedIn={handleSignedIn} />
              ) : (
                <PasswordForm client={client} onSignedIn={handleSignedIn} />
              ))}
            {options.data.oidc && (
              <div className="grid gap-2">
                {options.data.password && (
                  <span className="flex items-center gap-3 text-sm text-text-muted before:h-px before:flex-1 before:bg-border after:h-px after:flex-1 after:bg-border">
                    or
                  </span>
                )}
                <a
                  className={classes(
                    buttonClass(options.data.password ? "default" : "primary"),
                    "w-full",
                  )}
                  href={client.oidcStartUrl()}
                >
                  Sign in with {options.data.oidc.name}
                </a>
                {options.data.firstAccount && (
                  <p className="text-xs text-text-secondary">
                    The first person to sign in creates the server's first account.
                  </p>
                )}
              </div>
            )}
          </div>
        )}
      </m.div>
    </main>
  );
}

function PasswordForm({
  client,
  onSignedIn,
}: {
  client: AuthClient;
  onSignedIn: (account: Account) => void;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const signIn = useMutation({
    mutationFn: () => client.signIn({ username, password }),
    onSuccess: onSignedIn,
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    signIn.mutate();
  };
  return (
    <form className="grid gap-4" onSubmit={submit}>
      <h2 className="text-md font-semibold">Sign in</h2>
      <TextField
        label="Username"
        name="username"
        autoComplete="username"
        autoCapitalize="none"
        spellCheck={false}
        required
        value={username}
        onChange={(event) => setUsername(event.target.value.toLowerCase())}
      />
      <TextField
        label="Password"
        type="password"
        name="password"
        autoComplete="current-password"
        required
        value={password}
        onChange={(event) => setPassword(event.target.value)}
      />
      {signIn.isError && <Notice tone="danger" title={authErrorMessage(signIn.error)} />}
      <Button type="submit" variant="primary" className="w-full" disabled={signIn.isPending}>
        {signIn.isPending ? "Signing in" : "Sign in"}
      </Button>
    </form>
  );
}

function FirstAccountForm({
  client,
  onSignedIn,
}: {
  client: AuthClient;
  onSignedIn: (account: Account) => void;
}) {
  const [name, setName] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const create = useMutation({
    mutationFn: () => client.createFirstAccount({ name, username, password }),
    onSuccess: onSignedIn,
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    create.mutate();
  };
  return (
    <form className="grid gap-4" onSubmit={submit}>
      <div>
        <h2 className="text-md font-semibold">Create the first account</h2>
        <p className="text-sm text-text-secondary">
          This server has no accounts yet. The first one signs in with a password; later ones come
          from the sign-in provider, when the server has one.
        </p>
      </div>
      <TextField
        label="Your name"
        name="name"
        autoComplete="name"
        required
        maxLength={64}
        value={name}
        onChange={(event) => setName(event.target.value)}
      />
      <TextField
        label="Username"
        name="username"
        autoComplete="username"
        autoCapitalize="none"
        spellCheck={false}
        required
        minLength={2}
        maxLength={64}
        pattern="[a-z0-9][a-z0-9._\-]{1,63}"
        title="Lowercase letters, digits, dots, dashes and underscores"
        value={username}
        onChange={(event) => setUsername(event.target.value.toLowerCase())}
      />
      <TextField
        label="Password"
        hint="At least 10 characters."
        type="password"
        name="password"
        autoComplete="new-password"
        required
        minLength={10}
        maxLength={256}
        value={password}
        onChange={(event) => setPassword(event.target.value)}
      />
      {create.isError && <Notice tone="danger" title={authErrorMessage(create.error)} />}
      <Button type="submit" variant="primary" className="w-full" disabled={create.isPending}>
        {create.isPending ? "Creating" : "Create account"}
      </Button>
    </form>
  );
}
