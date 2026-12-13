import { Link, Route, Routes } from "react-router";
import { AlertsPage } from "./alerts/alerts-page";
import { AssetsPage } from "./assets/assets-page";
import { IncidentPage } from "./incidents/incident-page";
import { LogsPage } from "./logs/logs-page";
import { PivotPage } from "./pivot/pivot-page";
import { Header } from "./shell/header";
import { Notices } from "./shell/notices";

export function App() {
  return (
    <>
      <Header />
      <main className="mx-auto max-w-[100rem] px-4 pt-6 pb-24 sm:px-6">
        <Routes>
          <Route path="/" element={<AlertsPage />} />
          <Route path="/incidents/:id" element={<IncidentPage />} />
          <Route path="/logs" element={<LogsPage />} />
          <Route path="/pivot/:type/:value" element={<PivotPage />} />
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
    </>
  );
}
