import { useEffect, useId, useRef, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { Button, CheckRow, Field, Input } from "../ui";

export type DeleteProjectDialogProps = {
	open: boolean;
	targetLabel: string;
	count?: number;
	pending?: boolean;
	error?: string | null;
	onCancel: () => void;
	onConfirm: (opts: { blockResync: boolean; reason: string }) => void;
};

const FOCUSABLE =
	'button:not([disabled]), input:not([disabled]), [href], [tabindex]:not([tabindex="-1"])';

export function DeleteProjectDialog({
	open,
	targetLabel,
	count = 1,
	pending = false,
	error,
	onCancel,
	onConfirm,
}: DeleteProjectDialogProps) {
	const titleId = useId();
	const descId = useId();
	const panelRef = useRef<HTMLDivElement>(null);
	const cancelRef = useRef<HTMLButtonElement>(null);
	const restoreRef = useRef<HTMLElement | null>(null);
	const [blockResync, setBlockResync] = useState(true);
	const [reason, setReason] = useState("");

	useEffect(() => {
		if (!open) return;
		setBlockResync(true);
		setReason("");
		restoreRef.current = document.activeElement as HTMLElement | null;
		cancelRef.current?.focus();
		const prevOverflow = document.body.style.overflow;
		document.body.style.overflow = "hidden";
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape" && !pending) {
				e.preventDefault();
				onCancel();
				return;
			}
			if (e.key !== "Tab" || !panelRef.current) return;
			const els = Array.from(panelRef.current.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
				(el) => el.getClientRects().length > 0,
			);
			if (els.length === 0) return;
			const first = els[0]!;
			const last = els[els.length - 1]!;
			const active = document.activeElement as HTMLElement | null;
			if (e.shiftKey) {
				if (active === first || !panelRef.current.contains(active)) {
					e.preventDefault();
					last.focus();
				}
			} else if (active === last || !panelRef.current.contains(active)) {
				e.preventDefault();
				first.focus();
			}
		};
		window.addEventListener("keydown", onKey, true);
		return () => {
			document.body.style.overflow = prevOverflow;
			window.removeEventListener("keydown", onKey, true);
			restoreRef.current?.focus?.();
			restoreRef.current = null;
		};
	}, [open, pending, onCancel]);

	if (!open) return null;

	const plural = count > 1;
	const heading = plural ? `Delete ${count} projects` : `Delete ${targetLabel}`;

	return (
		<div className="confirm-layer" role="presentation" data-testid="delete-project-dialog">
			<button
				type="button"
				className="confirm-backdrop"
				aria-label="Cancel delete"
				tabIndex={-1}
				disabled={pending}
				onClick={onCancel}
			/>
			<div
				ref={panelRef}
				className="confirm-panel"
				role="alertdialog"
				aria-modal="true"
				aria-labelledby={titleId}
				aria-describedby={descId}
			>
				<div className="confirm-head">
					<span className="confirm-icon is-danger" aria-hidden="true">
						<AlertTriangle size={17} strokeWidth={1.9} />
					</span>
					<h2 id={titleId} className="confirm-title">
						{heading}
					</h2>
				</div>
				<div id={descId} className="confirm-message">
					<p>
						This permanently deletes {plural ? `${targetLabel} and` : `${targetLabel},`} all scan
						history, findings, snapshots, and schedules in Parcelot.
					</p>
					<div className="stack-sm" style={{ marginTop: 12 }}>
						<CheckRow
							label="Block provider sync from re-importing"
							hint="Keeps this repository out of Parcelot even when GitHub All repositories is enabled. Reversible anytime from Projects -> Excluded."
						>
							<input
								type="checkbox"
								checked={blockResync}
								disabled={pending}
								onChange={(e) => setBlockResync(e.target.checked)}
							/>
						</CheckRow>
						{blockResync && (
							<Field label="Reason (optional)" hint="Shown in Projects -> Excluded.">
								<Input
									value={reason}
									disabled={pending}
									maxLength={300}
									placeholder="Fork, archived, or out of scope"
									onChange={(e) => setReason(e.target.value)}
								/>
							</Field>
						)}
						{error && (
							<p className="errtext" role="alert" style={{ margin: 0 }}>
								{error}
							</p>
						)}
					</div>
				</div>
				<div className="confirm-actions">
					<button
						type="button"
						className="btn"
						ref={cancelRef}
						disabled={pending}
						onClick={onCancel}
					>
						Cancel
					</button>
					<Button
						variant="danger"
						disabled={pending}
						data-testid="confirm-delete-project"
						onClick={() => onConfirm({ blockResync, reason: reason.trim() })}
					>
						{pending ? "Deleting…" : plural ? `Delete ${count} projects` : "Delete project"}
					</Button>
				</div>
			</div>
		</div>
	);
}
