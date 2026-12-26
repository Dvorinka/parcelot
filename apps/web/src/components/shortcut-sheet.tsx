import { useEffect, useId, useRef } from "react";
import { X } from "lucide-react";

type ShortcutRow = {
	keys: string[];
	label: string;
};

type ShortcutSection = {
	title: string;
	rows: ShortcutRow[];
};

const SECTIONS: ShortcutSection[] = [
	{
		title: "Global",
		rows: [
			{ keys: ["Ctrl/Cmd + K"], label: "Open the command palette" },
			{ keys: ["/"], label: "Focus Board spotlight or vulnerability search" },
			{ keys: ["Ctrl/Cmd + B"], label: "Toggle the sidebar rail" },
			{ keys: ["?"], label: "Open the keyboard shortcut sheet" },
			{ keys: ["Esc"], label: "Close a dialog, drawer, menu, or clear active search" },
		],
	},
	{
		title: "Triage deck",
		rows: [
			{ keys: ["A"], label: "Inspect the current package" },
			{ keys: ["R"], label: "Open a fix PR for the current package" },
			{ keys: ["S"], label: "Skip the current package" },
			{ keys: ["Z"], label: "Undo the last skip" },
		],
	},
	{
		title: "Vulnerabilities list",
		rows: [
			{ keys: ["j", "k"], label: "Move focus down or up the rows" },
			{ keys: ["Enter"], label: "Inspect the focused row" },
			{ keys: ["x"], label: "Select the focused package for a grouped PR" },
			{ keys: ["/"], label: "Focus the vulnerability search field" },
		],
	},
	{
		title: "Filters and search",
		rows: [
			{ keys: ["Tab"], label: "Move between search and filter controls" },
			{ keys: ["Enter"], label: "Toggle the focused filter or open the Filters menu" },
			{ keys: ["Esc"], label: "Close the Filters menu or leave the active field" },
			{ keys: ["/"], label: "Focus search on Board and Vulnerabilities" },
		],
	},
];

export function ShortcutSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
	const panelRef = useRef<HTMLDivElement>(null);
	const closeRef = useRef<HTMLButtonElement>(null);
	const restoreFocusRef = useRef<HTMLElement | null>(null);
	const onCloseRef = useRef(onClose);
	onCloseRef.current = onClose;
	const titleId = useId();

	useEffect(() => {
		if (!open) return;
		restoreFocusRef.current = document.activeElement as HTMLElement | null;
		const panel = panelRef.current;
		const focusTarget = closeRef.current ?? panel;
		focusTarget?.focus();

		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") {
				e.preventDefault();
				onCloseRef.current();
				return;
			}
			if (e.key !== "Tab" || !panel) return;
			const focusable = Array.from(
				panel.querySelectorAll<HTMLElement>(
					'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
				),
			).filter((el) => el.offsetParent !== null || el === document.activeElement);
			if (focusable.length === 0) {
				e.preventDefault();
				panel.focus();
				return;
			}
			const first = focusable[0]!;
			const last = focusable[focusable.length - 1]!;
			const active = document.activeElement as HTMLElement | null;
			if (e.shiftKey) {
				if (active === first || !panel.contains(active)) {
					e.preventDefault();
					last.focus();
				}
			} else if (active === last || !panel.contains(active)) {
				e.preventDefault();
				first.focus();
			}
		};
		const prevOverflow = document.body.style.overflow;
		document.body.style.overflow = "hidden";
		window.addEventListener("keydown", onKey, true);
		return () => {
			document.body.style.overflow = prevOverflow;
			window.removeEventListener("keydown", onKey, true);
			const restore = restoreFocusRef.current;
			if (restore && typeof restore.focus === "function") restore.focus();
			restoreFocusRef.current = null;
		};
	}, [open]);

	if (!open) return null;

	return (
		<div
			className="shortcut-backdrop"
			onMouseDown={(e) => {
				if (e.target === e.currentTarget) onCloseRef.current();
			}}
		>
			<div
				className="shortcut-dialog"
				role="dialog"
				aria-modal="true"
				aria-labelledby={titleId}
				data-testid="shortcut-sheet"
				ref={panelRef}
				tabIndex={-1}
			>
				<header className="shortcut-head">
					<div>
						<h2 id={titleId}>Keyboard shortcuts</h2>
						<p className="muted text-[12.5px]">
							Shortcuts pause while typing in an input, textarea, or select.
						</p>
					</div>
					<button
						ref={closeRef}
						type="button"
						className="iconbtn"
						aria-label="Close keyboard shortcuts"
						title="Close (Esc)"
						onClick={() => onCloseRef.current()}
					>
						<X size={16} strokeWidth={1.8} aria-hidden="true" />
					</button>
				</header>
				<div className="shortcut-body">
					{SECTIONS.map((section) => (
						<section key={section.title} className="shortcut-section">
							<h3>{section.title}</h3>
							<dl className="shortcut-list">
								{section.rows.map((row) => (
									<div key={`${section.title}-${row.label}`} className="shortcut-row">
										<dt>
											<span className="shortcut-keys">
												{row.keys.map((key) => (
													<kbd key={key} className="shortcut-kbd">
														{key}
													</kbd>
												))}
											</span>
										</dt>
										<dd>{row.label}</dd>
									</div>
								))}
							</dl>
						</section>
					))}
				</div>
			</div>
		</div>
	);
}
