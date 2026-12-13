interface NoteFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  rows?: number;
}

/** A justification. The API wants at least 3 characters that aren't spaces. */
export function NoteField({ label, value, onChange, rows = 3 }: NoteFieldProps) {
  return (
    <label className="grid gap-1">
      <span className="text-muted">{label}</span>
      <textarea
        required
        minLength={3}
        maxLength={1000}
        rows={rows}
        className="field resize-y"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}
