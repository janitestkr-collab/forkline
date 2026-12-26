import { useMemo, useRef, useState, type FC, type KeyboardEvent } from 'react';
import { useOverlayFocus } from '../hooks/useOverlayFocus';
import { IconClose, IconSearch } from './Icons';
import '../styles/overlays.css';

export interface PaletteCommand {
  id: string;
  label: string;
  category: string;
  shortcut?: string;
  run: () => void;
}

interface CommandPaletteProps {
  isOpen: boolean;
  commands: PaletteCommand[];
  onClose: () => void;
}

export const CommandPalette: FC<CommandPaletteProps> = ({
  isOpen,
  commands,
  onClose,
}) => {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const dialogRef = useRef<HTMLDivElement | null>(null);

  useOverlayFocus(isOpen, dialogRef, onClose);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(
      (cmd) =>
        cmd.label.toLowerCase().includes(q) ||
        cmd.category.toLowerCase().includes(q)
    );
  }, [commands, query]);

  if (!isOpen) return null;

  const clampedIndex = filtered.length > 0 ? Math.min(activeIndex, filtered.length - 1) : 0;

  const executeSelected = (cmd: PaletteCommand | undefined) => {
    if (!cmd) return;
    setQuery('');
    setActiveIndex(0);
    onClose();
    cmd.run();
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (filtered.length > 0) {
        setActiveIndex((prev) => (prev + 1) % filtered.length);
      }
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (filtered.length > 0) {
        setActiveIndex((prev) => (prev - 1 + filtered.length) % filtered.length);
      }
    } else if (event.key === 'Enter') {
      event.preventDefault();
      executeSelected(filtered[clampedIndex]);
    }
  };

  return (
    <div
      className="overlay-backdrop"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="palette-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        tabIndex={-1}
        data-testid="command-palette"
      >
        <div className="palette-search-row">
          <IconSearch size={15} />
          <label htmlFor="palette-query" className="visually-hidden">
            Search commands
          </label>
          <input
            id="palette-query"
            type="text"
            className="palette-input"
            placeholder="Run a fork, switch mode, inspect proof..."
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            onKeyDown={handleKeyDown}
            autoComplete="off"
          />
          <button
            type="button"
            className="btn btn-ghost btn-compact"
            onClick={onClose}
            aria-label="Close command palette"
          >
            <IconClose size={14} />
          </button>
        </div>

        <ul className="palette-list" role="listbox" aria-label="Available commands">
          {filtered.length === 0 ? (
            <li className="palette-item-meta">No matching commands.</li>
          ) : (
            filtered.map((cmd, index) => (
              <li key={cmd.id} role="option" aria-selected={index === clampedIndex}>
                <button
                  type="button"
                  className="palette-item-btn"
                  data-active={index === clampedIndex ? 'true' : 'false'}
                  onMouseEnter={() => setActiveIndex(index)}
                  onClick={() => executeSelected(cmd)}
                  data-testid={`palette-cmd-${cmd.id}`}
                >
                  <span>{cmd.label}</span>
                  <span className="palette-item-meta">{cmd.shortcut ?? cmd.category}</span>
                </button>
              </li>
            ))
          )}
        </ul>

        <div className="palette-footer">
          <span>Arrows to navigate, Enter to run</span>
          <span className="mono-code">Esc to close</span>
        </div>
      </div>
    </div>
  );
};

export default CommandPalette;
