import { Link, Route, Routes } from "react-router";
import { AdminPage } from "./admin/admin-page";
import { AlertsPage } from "./alerts/alerts-page";
import { LiveProvider } from "./api/live";
import { useMe } from "./api/player";
import { AssetsPage } from "./assets/assets-page";
import { GamePage } from "./game/game-page";
import { IncidentPage } from "./incidents/incident-page";
import { LogsPage } from "./logs/logs-page";
import { PivotPage } from "./pivot/pivot-page";
import { ProgressPage } from "./player/progress-page";
import { ResultsPage } from "./player/results-page";
import { SignInPage } from "./player/sign-in-page";
import { Header } from "./shell/header";
import { Notices } from "./shell/notices";

export function App() {
  const { data: player, error } = useMe();
  if (player === null) return <SignInPage />;
  if (!player) {
    return <p className="p-6">{error ? <span role="alert">{error.message}</span> : "Loading…"}</p>;
  }
  return (
    <LiveProvider>
      <Header />
      <main className="mx-auto max-w-[90rem] px-4 pt-6 pb-24 sm:px-6">
        <Routes>
          <Route path="/" element={<AlertsPage />} />
          <Route path="/incidents/:id" element={<IncidentPage />} />
          <Route path="/logs" element={<LogsPage />} />
          <Route path="/pivot/:type/:value" element={<PivotPage />} />
          <Route path="/game" element={<GamePage />} />
          <Route path="/results" element={<ResultsPage />} />
          <Route path="/progress" element={<ProgressPage />} />
          {player.is_admin && <Route path="/admin" element={<AdminPage />} />}
          <Route path="/assets" element={<AssetsPage />} />
          <Route
            path="*"
            element={
              <p>
                There is no page here.{" "}
                <Link to="/" className="link">
                  Go to the alert queue
                </Link>
              </p>
            }
          />
        </Routes>
      </main>
      <Notices />
    </LiveProvider>
  );
}
