import { TimeControls } from "../game/time-controls";

/** Pausing and skipping time from any page. The rest of the game's controls are under Game. */
export const TimeMenuButton = () => (
  <button type="button" className="button" popoverTarget="time">
    Time
  </button>
);

export const TimeMenu = () => (
  <div
    id="time"
    popover="auto"
    className="fixed inset-auto top-28 right-4 m-0 w-80 max-w-[calc(100vw-2rem)] rounded-xl border border-line bg-panel p-4 text-ink shadow-xl shadow-night/20 sm:top-16 sm:right-6"
  >
    <TimeControls />
  </div>
);
