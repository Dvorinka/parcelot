import {
	Children,
	Fragment,
	isValidElement,
	useEffect,
	useId,
	useMemo,
	useRef,
	useState,
	type ButtonHTMLAttributes,
	type CSSProperties,
	type KeyboardEvent,
	type ReactNode,
	type RefObject,
	type SelectHTMLAttributes,
} from "react";
import { createPortal } from "react-dom";
import {
	AlertTriangle,
	CalendarDays,
	Check,
	ChevronDown,
	ChevronLeft,
	ChevronRight,
} from "lucide-react";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

function cn(...inputs: ClassValue[]) {
	return twMerge(clsx(inputs));
}

export type SelectChangeEvent = {
	target: { value: string; name?: string };
	currentTarget: { value: string };
};

type SelectProps = Omit<
	SelectHTMLAttributes<HTMLSelectElement>,
	"onChange" | "multiple" | "size" | "value" | "defaultValue" | "children"
> & {
	value?: string | number | readonly string[];
	defaultValue?: string | number | readonly string[];
	onChange?: (e: SelectChangeEvent) => void;
	children?: ReactNode;
};

type SelectOption = { value: string; label: ReactNode; disabled: boolean };

function extractOptions(children: ReactNode): SelectOption[] {
	const out: SelectOption[] = [];
	Children.forEach(children, (child) => {
		if (child === null || child === undefined || typeof child === "boolean") return;
		if (!isValidElement(child)) return;
		const props = child.props as { value?: unknown; disabled?: boolean; children?: ReactNode };
		if (child.type === "option") {
			const value = props.value !== undefined ? String(props.value) : String(props.children ?? "");
			out.push({
				value,
				label: props.children ?? value,
				disabled: Boolean(props.disabled),
			});
		} else if (child.type === "optgroup" || child.type === Fragment) {
			out.push(...extractOptions(props.children));
		}
	});
	return out;
}

function useMenuPosition(open: boolean, triggerRef: RefObject<HTMLButtonElement | null>) {
	const [style, setStyle] = useState<CSSProperties>({});
	useEffect(() => {
		if (!open) return;
		const update = () => {
			const el = triggerRef.current;
			if (!el) return;
			const r = el.getBoundingClientRect();
			const width = Math.min(Math.max(r.width, 180), window.innerWidth - 16);
			const spaceBelow = window.innerHeight - r.bottom - 12;
			const spaceAbove = r.top - 12;
			const openAbove = spaceBelow < 220 && spaceAbove > spaceBelow;
			const maxHeight = Math.max(120, Math.min(300, openAbove ? spaceAbove : spaceBelow));
			setStyle({
				left: Math.max(8, Math.min(r.left, window.innerWidth - width - 8)),
				top: openAbove ? Math.max(8, r.top - maxHeight - 6) : r.bottom + 6,
				width,
				maxHeight,
			});
		};
		update();
		window.addEventListener("resize", update);
		window.addEventListener("scroll", update, true);
		return () => {
			window.removeEventListener("resize", update);
			window.removeEventListener("scroll", update, true);
		};
	}, [open, triggerRef]);
	return style;
}

/**
 * Custom accessible select. It accepts the same option children and
 * event-shaped onChange as a native select, but renders a custom combobox and
 * listbox instead of the browser dropdown.
 */
export function Select({
	className,
	children,
	value,
	defaultValue,
	onChange,
	name,
	disabled,
	required,
	id,
	style,
	...rest
}: SelectProps) {
	const options = useMemo(() => extractOptions(children), [children]);
	const [internal, setInternal] = useState<string | null>(() =>
		defaultValue !== undefined ? String(defaultValue ?? "") : null,
	);
	const controlled = value !== undefined;
	const fallback = options[0]?.value ?? "";
	const current = controlled ? String(value ?? "") : (internal ?? fallback);
	const selectedIndex = options.findIndex((o) => o.value === current);
	const [open, setOpen] = useState(false);
	const [active, setActive] = useState(selectedIndex >= 0 ? selectedIndex : 0);
	const triggerRef = useRef<HTMLButtonElement>(null);
	const menuRef = useRef<HTMLDivElement>(null);
	const menuId = useId();
	const menuStyle = useMenuPosition(open, triggerRef);
	const selected = selectedIndex >= 0 ? options[selectedIndex] : undefined;

	useEffect(() => {
		if (!open) return;
		setActive(selectedIndex >= 0 ? selectedIndex : 0);
		const onPointer = (e: PointerEvent) => {
			const t = e.target as Node;
			if (triggerRef.current?.contains(t) || menuRef.current?.contains(t)) return;
			setOpen(false);
		};
		const onKey = (e: globalThis.KeyboardEvent) => {
			if (e.key === "Escape") {
				e.preventDefault();
				setOpen(false);
				triggerRef.current?.focus();
			}
		};
		window.addEventListener("pointerdown", onPointer, true);
		window.addEventListener("keydown", onKey);
		return () => {
			window.removeEventListener("pointerdown", onPointer, true);
			window.removeEventListener("keydown", onKey);
		};
	}, [open, selectedIndex]);

	const move = (dir: 1 | -1 | "first" | "last") => {
		if (options.length === 0) return;
		let next = active;
		if (dir === "first") next = 0;
		else if (dir === "last") next = options.length - 1;
		else {
			for (let step = 0; step < options.length; step++) {
				next = (next + dir + options.length) % options.length;
				if (!options[next]?.disabled) break;
			}
		}
		const clamped = Math.min(Math.max(next, 0), options.length - 1);
		setActive(clamped);
	};

	const commit = (next: string) => {
		if (!controlled) setInternal(next);
		setOpen(false);
		onChange?.({
			target: { value: next, name },
			currentTarget: { value: next },
		});
		triggerRef.current?.focus();
	};

	const onKeyDown = (e: KeyboardEvent<HTMLButtonElement>) => {
		if (disabled) return;
		switch (e.key) {
			case "ArrowDown":
				e.preventDefault();
				if (!open) setOpen(true);
				else move(1);
				break;
			case "ArrowUp":
				e.preventDefault();
				if (!open) setOpen(true);
				else move(-1);
				break;
			case "Home":
				if (open) {
					e.preventDefault();
					move("first");
				}
				break;
			case "End":
				if (open) {
					e.preventDefault();
					move("last");
				}
				break;
			case "Enter":
			case " ":
				if (open) {
					e.preventDefault();
					const opt = options[active];
					if (opt && !opt.disabled) commit(opt.value);
				} else {
					e.preventDefault();
					setOpen(true);
				}
				break;
			case "Escape":
				if (open) {
					e.preventDefault();
					setOpen(false);
				}
				break;
			case "Tab":
				setOpen(false);
				break;
		}
	};

	return (
		<span className="select-wrap" style={style}>
			{name && <input type="hidden" name={name} value={current} readOnly />}
			<button
				type="button"
				ref={triggerRef}
				id={id}
				className={cn("input select-trigger", className)}
				role="combobox"
				aria-haspopup="listbox"
				aria-expanded={open}
				aria-controls={menuId}
				aria-activedescendant={open && options[active] ? `${menuId}-opt-${active}` : undefined}
				aria-required={required || undefined}
				disabled={disabled}
				onClick={() => {
					if (!disabled) setOpen((v) => !v);
				}}
				onKeyDown={onKeyDown}
				{...(rest as unknown as ButtonHTMLAttributes<HTMLButtonElement>)}
			>
				<span className="select-value">{selected ? selected.label : "\u00a0"}</span>
				<ChevronDown
					size={14}
					strokeWidth={1.8}
					aria-hidden="true"
					className={cn("select-chev", open && "is-open")}
				/>
			</button>
			{open &&
				createPortal(
					<div
						ref={menuRef}
						id={menuId}
						role="listbox"
						aria-label={typeof rest["aria-label"] === "string" ? rest["aria-label"] : undefined}
						className="select-menu"
						style={menuStyle}
					>
						{options.map((opt, i) => (
							<button
								key={`${opt.value}-${i}`}
								type="button"
								id={`${menuId}-opt-${i}`}
								role="option"
								aria-selected={opt.value === current}
								disabled={opt.disabled}
								tabIndex={-1}
								className={cn(
									"select-option",
									i === active && "is-active",
									opt.value === current && "is-selected",
								)}
								onMouseEnter={() => setActive(i)}
								onClick={() => {
									if (!opt.disabled) commit(opt.value);
								}}
							>
								<span className="select-option-label">{opt.label}</span>
								{opt.value === current && (
									<Check size={14} strokeWidth={1.9} aria-hidden="true" className="select-check" />
								)}
							</button>
						))}
					</div>,
					document.body,
				)}
		</span>
	);
}

function pad2(n: number): string {
	return String(n).padStart(2, "0");
}

function isoDate(d: Date): string {
	return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
}

function parseIsoDate(value: string): Date | null {
	const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
	if (!m) return null;
	const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
	return Number.isNaN(d.getTime()) ? null : d;
}

function formatDisplayDate(value: string): string | null {
	const d = parseIsoDate(value);
	if (!d) return null;
	return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function buildMonthGrid(year: number, month: number): Date[] {
	const first = new Date(year, month, 1);
	const start = new Date(year, month, 1 - first.getDay());
	const days: Date[] = [];
	for (let i = 0; i < 42; i++) {
		days.push(new Date(start.getFullYear(), start.getMonth(), start.getDate() + i));
	}
	return days;
}

type DateFieldProps = {
	name?: string;
	value?: string;
	defaultValue?: string;
	onChange?: (value: string) => void;
	className?: string;
	placeholder?: string;
	required?: boolean;
	min?: string;
	max?: string;
	disabled?: boolean;
	id?: string;
	"aria-label"?: string;
	"data-testid"?: string;
};

/**
 * Custom date picker. Keeps an ISO yyyy-mm-dd hidden input so existing form
 * submissions and FormData consumers keep working without native date inputs.
 */
export function DateField({
	name,
	value,
	defaultValue,
	onChange,
	className,
	placeholder = "Pick a date",
	required,
	min,
	max,
	disabled,
	id,
	"aria-label": ariaLabel,
	"data-testid": testId,
}: DateFieldProps) {
	const [internal, setInternal] = useState(defaultValue ?? "");
	const controlled = value !== undefined;
	const current = controlled ? value : internal;
	const parsed = parseIsoDate(current);
	const [open, setOpen] = useState(false);
	const [viewYear, setViewYear] = useState(() => (parsed ?? new Date()).getFullYear());
	const [viewMonth, setViewMonth] = useState(() => (parsed ?? new Date()).getMonth());
	const triggerRef = useRef<HTMLButtonElement>(null);
	const menuRef = useRef<HTMLDivElement>(null);
	const menuId = useId();
	const menuStyle = useMenuPosition(open, triggerRef);
	const todayIso = isoDate(new Date());
	const display = formatDisplayDate(current);

	useEffect(() => {
		if (!open) return;
		const base = parseIsoDate(current) ?? new Date();
		setViewYear(base.getFullYear());
		setViewMonth(base.getMonth());
		const onPointer = (e: PointerEvent) => {
			const t = e.target as Node;
			if (triggerRef.current?.contains(t) || menuRef.current?.contains(t)) return;
			setOpen(false);
		};
		const onKey = (e: globalThis.KeyboardEvent) => {
			if (e.key === "Escape") {
				e.preventDefault();
				setOpen(false);
				triggerRef.current?.focus();
			}
		};
		window.addEventListener("pointerdown", onPointer, true);
		window.addEventListener("keydown", onKey);
		return () => {
			window.removeEventListener("pointerdown", onPointer, true);
			window.removeEventListener("keydown", onKey);
		};
	}, [open, current]);

	const choose = (next: string) => {
		if (!controlled) setInternal(next);
		setOpen(false);
		onChange?.(next);
		triggerRef.current?.focus();
	};

	const days = buildMonthGrid(viewYear, viewMonth);
	const monthLabel = new Date(viewYear, viewMonth, 1).toLocaleDateString(undefined, {
		month: "long",
		year: "numeric",
	});
	const outOfRange = (iso: string) => Boolean((min && iso < min) || (max && iso > max));

	return (
		<span className="select-wrap date-wrap">
			{name && <input type="hidden" name={name} value={current} readOnly />}
			<button
				type="button"
				ref={triggerRef}
				id={id}
				className={cn("input date-trigger", className)}
				aria-haspopup="dialog"
				aria-expanded={open}
				aria-controls={menuId}
				aria-label={ariaLabel}
				aria-required={required || undefined}
				disabled={disabled}
				data-testid={testId}
				onClick={() => setOpen((v) => !v)}
			>
				<span className={cn("date-value", !display && "is-placeholder")}>
					{display ?? placeholder}
				</span>
				<CalendarDays size={14} strokeWidth={1.7} aria-hidden="true" className="select-chev" />
			</button>
			{open &&
				createPortal(
					<div
						ref={menuRef}
						id={menuId}
						role="dialog"
						aria-label="Choose date"
						className="date-menu"
						style={menuStyle}
					>
						<div className="date-menu-head">
							<button
								type="button"
								className="iconbtn"
								aria-label="Previous month"
								onClick={() => {
									const d = new Date(viewYear, viewMonth - 1, 1);
									setViewYear(d.getFullYear());
									setViewMonth(d.getMonth());
								}}
							>
								<ChevronLeft size={15} strokeWidth={1.8} aria-hidden="true" />
							</button>
							<span className="date-menu-title">{monthLabel}</span>
							<button
								type="button"
								className="iconbtn"
								aria-label="Next month"
								onClick={() => {
									const d = new Date(viewYear, viewMonth + 1, 1);
									setViewYear(d.getFullYear());
									setViewMonth(d.getMonth());
								}}
							>
								<ChevronRight size={15} strokeWidth={1.8} aria-hidden="true" />
							</button>
						</div>
						<div className="date-weekdays" aria-hidden="true">
							{["Su", "Mo", "Tu", "We", "Th", "Fr", "Sa"].map((d) => (
								<span key={d}>{d}</span>
							))}
						</div>
						<div className="date-grid" role="grid">
							{days.map((d) => {
								const iso = isoDate(d);
								const isCurrentMonth = d.getMonth() === viewMonth;
								const isSelected = iso === current;
								const isToday = iso === todayIso;
								const blocked = outOfRange(iso);
								return (
									<button
										key={iso}
										type="button"
										role="gridcell"
										aria-selected={isSelected}
										aria-disabled={blocked || undefined}
										disabled={blocked}
										className={cn(
											"date-day",
											!isCurrentMonth && "is-outside",
											isSelected && "is-selected",
											isToday && "is-today",
										)}
										onClick={() => choose(iso)}
									>
										{d.getDate()}
									</button>
								);
							})}
						</div>
						<div className="date-menu-foot">
							<button
								type="button"
								className="link-btn"
								disabled={outOfRange(todayIso)}
								onClick={() => choose(todayIso)}
							>
								Today
							</button>
							<button type="button" className="link-btn" onClick={() => choose("")}>
								Clear
							</button>
						</div>
					</div>,
					document.body,
				)}
		</span>
	);
}

export type ConfirmOptions = {
	title: string;
	message?: ReactNode;
	confirmLabel?: string;
	cancelLabel?: string;
	tone?: "danger" | "primary";
};

type PendingConfirm = ConfirmOptions & { resolve: (ok: boolean) => void };

let confirmListener: ((pending: PendingConfirm) => void) | null = null;

/** Opens the custom confirmation dialog. Resolves true only when confirmed. */
export function confirmDialog(options: ConfirmOptions | string): Promise<boolean> {
	const pending: ConfirmOptions =
		typeof options === "string" ? { title: "Confirm action", message: options } : options;
	return new Promise<boolean>((resolve) => {
		if (!confirmListener) {
			resolve(false);
			return;
		}
		confirmListener({ ...pending, resolve });
	});
}

export function ConfirmHost() {
	const [pending, setPending] = useState<PendingConfirm | null>(null);
	const confirmRef = useRef<HTMLButtonElement>(null);
	const cancelRef = useRef<HTMLButtonElement>(null);
	const panelRef = useRef<HTMLDivElement>(null);

	useEffect(() => {
		confirmListener = (next) => {
			setPending((prev) => {
				prev?.resolve(false);
				return next;
			});
		};
		return () => {
			confirmListener = null;
		};
	}, []);

	useEffect(() => {
		if (!pending) return;
		const restore = document.activeElement as HTMLElement | null;
		(cancelRef.current ?? confirmRef.current)?.focus();
		const onKey = (e: globalThis.KeyboardEvent) => {
			if (e.key === "Escape") {
				e.preventDefault();
				pending.resolve(false);
				setPending(null);
				return;
			}
			if (e.key !== "Tab") return;
			const buttons = Array.from(
				panelRef.current?.querySelectorAll<HTMLElement>("button:not([disabled])") ?? [],
			);
			if (buttons.length === 0) return;
			const first = buttons[0];
			const last = buttons[buttons.length - 1];
			const activeEl = document.activeElement as HTMLElement | null;
			if (!first || !last) return;
			if (e.shiftKey) {
				if (activeEl === first || !panelRef.current?.contains(activeEl)) {
					e.preventDefault();
					last.focus();
				}
			} else if (activeEl === last || !panelRef.current?.contains(activeEl)) {
				e.preventDefault();
				first.focus();
			}
		};
		window.addEventListener("keydown", onKey, true);
		return () => {
			window.removeEventListener("keydown", onKey, true);
			restore?.focus?.();
		};
	}, [pending]);

	const resolve = (ok: boolean) => {
		pending?.resolve(ok);
		setPending(null);
	};

	if (!pending) return null;
	const danger = (pending.tone ?? "danger") === "danger";
	return createPortal(
		<div className="confirm-layer" role="presentation">
			<button
				type="button"
				className="confirm-backdrop"
				aria-label="Dismiss dialog"
				tabIndex={-1}
				onClick={() => resolve(false)}
			/>
			<div
				ref={panelRef}
				className="confirm-panel"
				role="alertdialog"
				aria-modal="true"
				aria-labelledby="confirm-dialog-title"
				aria-describedby={pending.message ? "confirm-dialog-message" : undefined}
			>
				<div className="confirm-head">
					<span className={cn("confirm-icon", danger && "is-danger")} aria-hidden="true">
						<AlertTriangle size={17} strokeWidth={1.8} />
					</span>
					<h2 id="confirm-dialog-title" className="confirm-title">
						{pending.title}
					</h2>
				</div>
				{pending.message && (
					<div id="confirm-dialog-message" className="confirm-message">
						{pending.message}
					</div>
				)}
				<div className="confirm-actions">
					<button
						type="button"
						ref={cancelRef}
						className="btn btn-sm"
						onClick={() => resolve(false)}
					>
						{pending.cancelLabel ?? "Cancel"}
					</button>
					<button
						type="button"
						ref={confirmRef}
						className={cn("btn btn-sm", danger ? "btn-danger" : "btn-primary")}
						onClick={() => resolve(true)}
					>
						{pending.confirmLabel ?? "Confirm"}
					</button>
				</div>
			</div>
		</div>,
		document.body,
	);
}

/** Custom toggle switch used for boolean policy and preference controls. */
export function Switch({
	checked,
	onChange,
	label,
	description,
	disabled,
	id,
	"data-testid": testId,
}: {
	checked: boolean;
	onChange: (checked: boolean) => void;
	label: ReactNode;
	description?: ReactNode;
	disabled?: boolean;
	id?: string;
	"data-testid"?: string;
}) {
	return (
		<button
			type="button"
			id={id}
			role="switch"
			aria-checked={checked}
			disabled={disabled}
			data-testid={testId}
			className={cn("switch-row", checked && "is-on")}
			onClick={() => {
				if (!disabled) onChange(!checked);
			}}
		>
			<span className="switch-text">
				<span className="switch-label">{label}</span>
				{description && <span className="switch-desc">{description}</span>}
			</span>
			<span className="switch-track" aria-hidden="true">
				<span className="switch-thumb" />
			</span>
		</button>
	);
}

/** Custom file chooser trigger. The native input stays hidden for accessibility. */
export function FileField({
	accept,
	onChange,
	disabled,
	ariaLabel,
	buttonLabel = "Choose file",
	className,
	"data-testid": testId,
}: {
	accept?: string;
	onChange: (file: File | null) => void;
	disabled?: boolean;
	ariaLabel: string;
	buttonLabel?: string;
	className?: string;
	"data-testid"?: string;
}) {
	const inputRef = useRef<HTMLInputElement>(null);
	const [fileName, setFileName] = useState("");
	return (
		<span className={cn("file-field", className)} data-testid={testId}>
			<input
				ref={inputRef}
				type="file"
				accept={accept}
				disabled={disabled}
				aria-label={ariaLabel}
				className="file-field-input"
				onChange={(e) => {
					const file = e.target.files?.[0] ?? null;
					setFileName(file?.name ?? "");
					onChange(file);
				}}
			/>
			<button
				type="button"
				className="btn btn-sm file-field-button"
				disabled={disabled}
				onClick={() => inputRef.current?.click()}
			>
				{fileName || buttonLabel}
			</button>
			{fileName && !disabled && (
				<button
					type="button"
					className="btn btn-sm btn-ghost"
					aria-label="Clear selected file"
					onClick={() => {
						setFileName("");
						if (inputRef.current) inputRef.current.value = "";
						onChange(null);
					}}
				>
					Clear
				</button>
			)}
		</span>
	);
}
