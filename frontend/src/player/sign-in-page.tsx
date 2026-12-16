import { type FormEvent, useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { useSignIn, useSignInOptions } from "../api/player";

const NAMES: Record<string, string> = { github: "GitHub", google: "Google" };

export function SignInPage() {
  const { data: options, error } = useSignInOptions();
  const [params] = useSearchParams();
  useEffect(() => {
    document.title = "Halcyon SOC";
  }, []);

  return (
    <main className="grid min-h-dvh content-center justify-items-center px-4 py-12">
      <div className="card w-full max-w-md p-6 sm:p-8">
        <h1 className="wide flex items-center gap-3 text-2xl font-semibold">
          <span className="rounded-lg bg-night p-1">
            <img src="/favicon.svg" alt="" className="size-9" />
          </span>
          Halcyon SOC
        </h1>
        <p className="mt-4">
          Learn how security analysts work. You get alerts from a made-up company, find out what
          happened, and decide what to do. Afterwards you see what was right and why.
        </p>
        {params.get("sign-in") === "failed" && (
          <p role="alert" className="mt-4 text-p1">
            Signing in didn't work. Please try again.
          </p>
        )}
        {error && (
          <p role="alert" className="mt-4 text-p1">
            {error.message}
          </p>
        )}
        {options && options.providers.length > 0 && (
          <div className="mt-6 grid gap-2">
            {options.providers.map((name) => (
              <a key={name} href={`/api/auth/${name}/start`} className="button-main text-center">
                Continue with {NAMES[name] ?? name}
              </a>
            ))}
            <p className="mt-2 text-sm text-muted">
              Only your name there, the ID of your account and your results are stored. No email
              address, no password.
            </p>
          </div>
        )}
        {options?.local && <LocalForm />}
        {options && !options.local && options.providers.length === 0 && (
          <p role="alert" className="mt-6">
            Nobody can sign in yet: the owner of this site still has to set up GitHub or Google.
          </p>
        )}
      </div>
    </main>
  );
}

/** On your own computer, a name is enough to tell players apart. */
function LocalForm() {
  const signIn = useSignIn();
  const [name, setName] = useState("");
  const submit = (event: FormEvent) => {
    event.preventDefault();
    signIn.mutate(name);
  };
  return (
    <form onSubmit={submit} className="mt-6 grid gap-2">
      <label htmlFor="name" className="font-medium">
        Your name
      </label>
      <div className="flex gap-2">
        <input
          id="name"
          className="field min-w-0 grow"
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={40}
          autoComplete="nickname"
          required
        />
        <button type="submit" className="button-main" disabled={signIn.isPending}>
          Start playing
        </button>
      </div>
      <p className="text-sm text-muted">Use the same name next time to find your progress again.</p>
      {signIn.error && (
        <p role="alert" className="text-p1">
          {signIn.error.message}
        </p>
      )}
    </form>
  );
}
