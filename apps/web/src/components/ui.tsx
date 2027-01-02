import { Select } from "./controls";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import {
	useEffect,
	useRef,
	useState,
	type ButtonHTMLAttributes,
	type CSSProperties,
	type InputHTMLAttributes,
	type ReactNode,
	type Ref,
} from "react";
import { Link } from "react-router-dom";
import { Check, Copy, X } from "lucide-react";
import { Knight } from "./brand";

export type ThemeMode = "paper" | "ink";

export function useTheme(): [ThemeMode, () => void] {
	const [theme, setTheme] = useState<ThemeMode>(() =>
		document.documentElement.dataset.theme === "ink" ? "ink" : "paper",
	);
	const toggle = () => {
		const next: ThemeMode = theme === "paper" ? "ink" : "paper";
		document.documentElement.dataset.theme = next;
		localStorage.setItem("parcelot-theme", next);
		const meta = document.querySelector('meta[name="theme-color"]');
		if (meta) meta.setAttribute("content", next === "ink" ? "#1c1e22" : "#d8dadf");
		setTheme(next);
	};
	return [theme, toggle];
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
	const [copied, setCopied] = useState(false);
	const timerRef = useRef<number | undefined>(undefined);
	useEffect(() => () => window.clearTimeout(timerRef.current), []);
	return (
		<Button
			size="sm"
			onClick={async () => {
				try {
					await navigator.clipboard.writeText(value);
					setCopied(true);
					window.clearTimeout(timerRef.current);
					timerRef.current = window.setTimeout(() => setCopied(false), 1800);
				} catch {
					setCopied(false);
				}
			}}
		>
			{copied ? (
				<Check size={13} strokeWidth={1.8} aria-hidden="true" />
			) : (
				<Copy size={13} strokeWidth={1.8} aria-hidden="true" />
			)}
			{copied ? "Copied" : label}
		</Button>
	);
}

export function cn(...inputs: ClassValue[]) {
	return twMerge(clsx(inputs));
}

export type Tone = "ok" | "err" | "warn" | "live" | "outline";

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
	variant?: "default" | "primary" | "accent" | "danger" | "ghost";
	size?: "md" | "sm";
};

export function Button({
	className,
	variant = "default",
	size = "md",
	type = "button",
	...props
}: ButtonProps) {
	return (
		<button
			type={type}
			className={cn(
				"btn",
				variant !== "default" && `btn-${variant}`,
				size === "sm" && "btn-sm",
				className,
			)}
			{...props}
		/>
	);
}

/** A router link styled as a button. Navigation stays a real anchor. */
export function ButtonLink({
	to,
	variant = "default",
	size = "md",
	className,
	children,
}: {
	to: string;
	variant?: ButtonProps["variant"];
	size?: ButtonProps["size"];
	className?: string;
	children: ReactNode;
}) {
	return (
		<Link
			to={to}
			className={cn(
				"btn",
				variant !== "default" && `btn-${variant}`,
				size === "sm" && "btn-sm",
				className,
			)}
		>
			{children}
		</Link>
	);
}

export function Input({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
	return <input className={cn("input", className)} {...props} />;
}

export function PageHeader({
	title,
	desc,
	meta,
	actions,
	crumbs,
}: {
	title: ReactNode;
	desc?: ReactNode;
	meta?: ReactNode;
	actions?: ReactNode;
	crumbs?: { to: string; label: string }[];
}) {
	return (
		<header className="ph">
			<div className="ph-main">
				{crumbs && (
					<nav className="crumbs" aria-label="Breadcrumb">
						{crumbs.map((c) => (
							<span key={c.to} className="contents">
								<Link to={c.to}>{c.label}</Link>
								<span aria-hidden>/</span>
							</span>
						))}
					</nav>
				)}
				<h1>{title}</h1>
				{desc && <p className="ph-desc">{desc}</p>}
				{meta && <div className="ph-meta">{meta}</div>}
			</div>
			{actions && <div className="ph-actions">{actions}</div>}
		</header>
	);
}

export function Card({
	title,
	sub,
	actions,
	children,
	foot,
	className,
	testId,
	headingRef,
}: {
	title?: ReactNode;
	sub?: ReactNode;
	actions?: ReactNode;
	children: ReactNode;
	foot?: ReactNode;
	className?: string;
	testId?: string;
	headingRef?: Ref<HTMLHeadingElement>;
}) {
	return (
		<section className={cn("card", className)} data-testid={testId}>
			{(title || actions) && (
				<header className="card-head">
					<div className="card-heading">
						{title && (
							<h2 ref={headingRef} tabIndex={headingRef ? -1 : undefined} className="card-title">
								{title}
							</h2>
						)}
						{sub && <p className="card-sub">{sub}</p>}
					</div>
					{actions && <div className="card-actions">{actions}</div>}
				</header>
			)}
			{children}
			{foot && <footer className="card-foot">{foot}</footer>}
		</section>
	);
}

export function Stat({
	label,
	value,
	hint,
	tone,
	to,
}: {
	label: string;
	value: ReactNode;
	hint?: ReactNode;
	tone?: Exclude<Tone, "outline">;
	to?: string;
}) {
	const rendered = typeof value === "number" ? value.toLocaleString() : value;
	const body = (
		<>
			<span className="stat-label">{label}</span>
			<span className="stat-value">{rendered}</span>
			{hint && <span className="stat-hint">{hint}</span>}
		</>
	);
	return to ? (
		<Link to={to} className="stat" data-tone={tone}>
			{body}
		</Link>
	) : (
		<div className="stat" data-tone={tone}>
			{body}
		</div>
	);
}

export function Stats({ children, label }: { children: ReactNode; label: string }) {
	return (
		<div className="stats" role="group" aria-label={label}>
			{children}
		</div>
	);
}

export function Tag({
	tone,
	dot,
	children,
	title,
}: {
	tone?: Tone;
	dot?: boolean;
	children: ReactNode;
	title?: string;
}) {
	return (
		<span className="tag" data-tone={tone} title={title}>
			{dot && <i aria-hidden="true" />}
			{children}
		</span>
	);
}

const STATUS_TONE: Record<string, Tone> = {
	connected: "ok",
	succeeded: "ok",
	processed: "ok",
	fetched: "ok",
	parsed: "ok",
	online: "ok",
	active: "ok",
	failed: "err",
	error: "err",
	running: "live",
	queued: "live",
	cancelling: "live",
	skipped: "warn",
	unsupported: "warn",
	setup_pending: "warn",
	removed: "warn",
	deferred: "warn",
	draining: "warn",
	offline: "warn",
	pr_opened: "ok",
	verified: "ok",
	pass: "ok",
	ready: "ok",
	rejected: "err",
	fail: "err",
	approved: "live",
	in_progress: "live",
	verifying: "live",
	pending: "live",
	proposed: "warn",
	partial: "warn",
	warn: "warn",
	missing_evidence: "warn",
	disabled: "outline",
	revoked: "outline",
	cancelled: "outline",
};

export function statusTone(status: string): Tone | undefined {
	return STATUS_TONE[status];
}

function formatStatusLabel(status: string): string {
	const text = status.replaceAll("_", " ");
	return text.length > 0 ? text.charAt(0).toUpperCase() + text.slice(1) : text;
}

export function StatusTag({ status, label }: { status: string; label?: string }) {
	return (
		<span className="status-ind" data-tone={statusTone(status)}>
			<i aria-hidden="true" />
			<span>{label ?? formatStatusLabel(status)}</span>
		</span>
	);
}

export function Notice({
	tone,
	children,
}: {
	tone?: "ok" | "warn" | "err" | "live";
	children: ReactNode;
}) {
	return (
		<div
			className="notice"
			data-tone={tone}
			role={tone === "err" ? "alert" : undefined}
			aria-live={tone === "err" ? undefined : "polite"}
		>
			<div>{children}</div>
		</div>
	);
}

export function EmptyState({
	title,
	hint,
	action,
	icon,
	illustration,
}: {
	title: string;
	hint?: ReactNode;
	action?: ReactNode;
	icon?: ReactNode;
	illustration?: ReactNode;
}) {
	return (
		<div className="empty" data-knight-field>
			{illustration ? (
				illustration
			) : icon ? (
				<span className="empty-icon" aria-hidden>
					{icon}
				</span>
			) : (
				<Knight size={88} calm />
			)}
			<b>{title}</b>
			{hint && <p>{hint}</p>}
			{action}
		</div>
	);
}

export function KV({ rows }: { rows: [ReactNode, ReactNode][] }) {
	return (
		<div className="kv">
			{rows.map(([k, v], i) => (
				<Pair key={i} k={k} v={v} />
			))}
		</div>
	);
}

function Pair({ k, v }: { k: ReactNode; v: ReactNode }) {
	return (
		<>
			<span>{k}</span>
			<span>{v}</span>
		</>
	);
}

export type Column<T> = {
	key: string;
	label: string;
	header?: ReactNode;
	render: (row: T) => ReactNode;
	/** Primary cells lead each stacked record on narrow screens. */
	primary?: boolean;
	/** Header is visually hidden (e.g. an actions column). */
	hideLabel?: boolean;
	align?: "right";
	nowrap?: boolean;
};

export function Table<T>({
	rows,
	columns,
	rowKey,
	minWidth,
	testId,
}: {
	rows: T[];
	columns: Column<T>[];
	rowKey: (row: T) => string;
	minWidth?: number;
	testId?: string;
}) {
	const style = minWidth ? ({ "--table-min": `${minWidth}px` } as CSSProperties) : undefined;
	return (
		<div className="table-wrap" data-testid={testId}>
			<table className="dt" style={style}>
				<thead>
					<tr>
						{columns.map((c) => (
							<th key={c.key} scope="col" className={cn(c.align === "right" && "right")}>
								{c.header ?? (c.hideLabel ? <span className="sr-only">{c.label}</span> : c.label)}
							</th>
						))}
					</tr>
				</thead>
				<tbody>
					{rows.map((row) => (
						<tr key={rowKey(row)}>
							{columns.map((c) => (
								<td
									key={c.key}
									data-label={c.primary || c.hideLabel ? undefined : c.label}
									data-primary={c.primary || undefined}
									className={cn(c.align === "right" && "right", c.nowrap && "nowrap")}
								>
									{c.render(row)}
								</td>
							))}
						</tr>
					))}
				</tbody>
			</table>
		</div>
	);
}

export function Pager({
	offset,
	total,
	page,
	onChange,
	pageSizeOptions,
	onPageSizeChange,
}: {
	offset: number;
	total: number;
	page: number;
	onChange: (offset: number) => void;
	pageSizeOptions?: number[];
	onPageSizeChange?: (size: number) => void;
}) {
	const minPage =
		pageSizeOptions && pageSizeOptions.length > 0 ? Math.min(...pageSizeOptions) : page;
	const showSizeSelector = Boolean(pageSizeOptions && onPageSizeChange && total > minPage);
	if (total <= page && !showSizeSelector) return null;
	return (
		<span className="pager">
			{showSizeSelector && pageSizeOptions && onPageSizeChange && (
				<Select
					className="input pager-size"
					aria-label="Rows per page"
					value={page}
					onChange={(e) => onPageSizeChange(Number(e.target.value))}
				>
					{pageSizeOptions.map((n) => (
						<option key={n} value={n}>
							{n} / page
						</option>
					))}
				</Select>
			)}
			<Button
				size="sm"
				disabled={offset === 0}
				onClick={() => onChange(Math.max(0, offset - page))}
			>
				Previous
			</Button>
			<span>
				{(offset + 1).toLocaleString()}–{Math.min(offset + page, total).toLocaleString()} of{" "}
				{total.toLocaleString()}
			</span>
			<Button size="sm" disabled={offset + page >= total} onClick={() => onChange(offset + page)}>
				Next
			</Button>
		</span>
	);
}

export function Segmented<T extends string>({
	value,
	options,
	onChange,
	label,
}: {
	value: T;
	options: { id: T; label: string; count?: number }[];
	onChange: (id: T) => void;
	label: string;
}) {
	return (
		<div className="seg" role="group" aria-label={label}>
			{options.map((o) => (
				<button
					key={o.id}
					type="button"
					aria-pressed={value === o.id}
					onClick={() => onChange(o.id)}
				>
					{o.label}
					{o.count !== undefined && <span className="seg-count">{o.count.toLocaleString()}</span>}
				</button>
			))}
		</div>
	);
}

export function Loading({ children: _children }: { children?: ReactNode }) {
	return (
		<div className="bones-page" role="status" aria-busy="true" aria-label="Loading content">
			<div className="bones-bar" />
			<div className="bones-stats">
				<div className="bones-stat" />
				<div className="bones-stat" />
				<div className="bones-stat" />
				<div className="bones-stat" />
			</div>
			<div className="bones-card">
				<div className="bones-row" />
				<div className="bones-row" />
				<div className="bones-row" />
				<div className="bones-row" />
			</div>
		</div>
	);
}

export function PageLoading() {
	return (
		<Loading>
			<div className="h-64" />
		</Loading>
	);
}

export function Time({ value }: { value?: string | null }) {
	if (!value) return <span className="muted">never</span>;
	const d = new Date(value);
	if (Number.isNaN(d.getTime())) return <span className="muted">unknown</span>;
	return (
		<time dateTime={value} title={d.toLocaleString()}>
			{d.toLocaleString(undefined, {
				month: "short",
				day: "numeric",
				hour: "2-digit",
				minute: "2-digit",
			})}
		</time>
	);
}

const FOCUSABLE_SELECTOR =
	'a[href], area[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), iframe, summary, [contenteditable="true"], [tabindex]:not([tabindex="-1"])';

function drawerFocusable(panel: HTMLElement): HTMLElement[] {
	return Array.from(panel.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((el) => {
		if (el.closest("[hidden], [inert]")) return false;
		const details = el.closest("details");
		if (details && !details.open && el.tagName !== "SUMMARY") return false;
		return el.getClientRects().length > 0 && window.getComputedStyle(el).visibility !== "hidden";
	});
}

export function SlideDrawer({
	open,
	onClose,
	title,
	subtitle,
	actions,
	testId,
	children,
}: {
	open: boolean;
	onClose: () => void;
	title: ReactNode;
	subtitle?: ReactNode;
	actions?: ReactNode;
	testId?: string;
	children: ReactNode;
}) {
	const panelRef = useRef<HTMLElement>(null);
	const titleId = useRef(`drawer-title-${Math.random().toString(36).slice(2, 9)}`);
	const restoreFocusRef = useRef<HTMLElement | null>(null);

	useEffect(() => {
		if (!open) return;
		// Remember what had focus so we can restore it on close.
		restoreFocusRef.current = document.activeElement as HTMLElement | null;

		const panel = panelRef.current;
		if (panel) {
			// Move focus into the dialog: first focusable element, or the panel itself.
			const focusable = drawerFocusable(panel)[0];
			(focusable ?? panel).focus();
		}

		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") {
				e.preventDefault();
				onClose();
				return;
			}
			if (e.key !== "Tab" || !panel) return;
			// Focus trap: keep Tab / Shift+Tab cycling inside the dialog.
			const focusableEls = drawerFocusable(panel);
			if (focusableEls.length === 0) {
				e.preventDefault();
				panel.focus();
				return;
			}
			const first = focusableEls[0]!;
			const last = focusableEls[focusableEls.length - 1]!;
			const active = document.activeElement as HTMLElement | null;
			if (e.shiftKey) {
				if (active === first || !panel.contains(active)) {
					e.preventDefault();
					last.focus();
				}
			} else {
				if (active === last || !panel.contains(active)) {
					e.preventDefault();
					first.focus();
				}
			}
		};
		const prevOverflow = document.body.style.overflow;
		document.body.style.overflow = "hidden";
		window.addEventListener("keydown", onKey, true);
		return () => {
			document.body.style.overflow = prevOverflow;
			window.removeEventListener("keydown", onKey, true);
			// Restore focus to the element that opened the drawer.
			const restore = restoreFocusRef.current;
			if (restore && typeof restore.focus === "function") {
				restore.focus();
			}
			restoreFocusRef.current = null;
		};
	}, [open, onClose]);

	if (!open) return null;

	return (
		<div
			className="drawer-layer"
			role="dialog"
			aria-modal="true"
			aria-labelledby={titleId.current}
			data-testid={testId}
		>
			<button
				type="button"
				className="drawer-backdrop"
				aria-label="Close inspector"
				tabIndex={-1}
				onClick={onClose}
			/>
			<aside className="drawer-panel" ref={panelRef} tabIndex={-1}>
				<header className="drawer-head">
					<div className="drawer-heading">
						<h2 className="drawer-title" id={titleId.current}>
							{title}
						</h2>
						{subtitle && <div className="drawer-sub">{subtitle}</div>}
					</div>
					<div className="drawer-head-actions">
						{actions}
						<button
							type="button"
							className="iconbtn"
							aria-label="Close panel"
							title="Close (Esc)"
							onClick={onClose}
						>
							<X size={16} strokeWidth={1.8} aria-hidden="true" />
						</button>
					</div>
				</header>
				<div className="drawer-body">{children}</div>
			</aside>
		</div>
	);
}

export function Field({
	label,
	hint,
	error,
	className,
	children,
}: {
	label: string;
	hint?: ReactNode;
	error?: ReactNode;
	className?: string;
	children: ReactNode;
}) {
	return (
		<label className={cn("field form-field", className)}>
			<span className="form-field-label">{label}</span>
			{children}
			{hint && !error && <span className="form-field-hint">{hint}</span>}
			{error && (
				<span className="form-field-error" role="alert">
					{error}
				</span>
			)}
		</label>
	);
}

export function FormGrid({ children, className }: { children: ReactNode; className?: string }) {
	return <div className={cn("form-grid", className)}>{children}</div>;
}

export function CheckRow({
	label,
	hint,
	className,
	children,
}: {
	label: string;
	hint?: ReactNode;
	className?: string;
	children: ReactNode;
}) {
	return (
		<label className={cn("check-row", className)}>
			{children}
			<span className="check-row-text">
				<span>{label}</span>
				{hint && <span className="check-row-hint">{hint}</span>}
			</span>
		</label>
	);
}

export function Disclosure({
	title,
	summary,
	open,
	defaultOpen,
	className,
	children,
}: {
	title: ReactNode;
	summary?: ReactNode;
	open?: boolean;
	defaultOpen?: boolean;
	className?: string;
	children: ReactNode;
}) {
	return (
		<details className={cn("disclosure", className)} open={open ?? defaultOpen}>
			<summary className="disclosure-summary disclosure-head">
				<span className="disclosure-title">{title}</span>
				{summary && <span className="muted text-[12px]">{summary}</span>}
				<span className="disclosure-chev" aria-hidden="true">
					▾
				</span>
			</summary>
			<div className="disclosure-body">{children}</div>
		</details>
	);
}

export function Subpanel({
	title,
	sub,
	className,
	children,
}: {
	title?: ReactNode;
	sub?: ReactNode;
	className?: string;
	children: ReactNode;
}) {
	return (
		<section className={cn("subpanel surface-well", className)}>
			{(title || sub) && (
				<div className="subpanel-head">
					{title && <h3 className="subpanel-title">{title}</h3>}
					{sub && <p className="card-sub">{sub}</p>}
				</div>
			)}
			{children}
		</section>
	);
}
