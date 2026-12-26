import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, apiErrorMessage, type ResponseOf } from "../../lib/api";
import { Field, Button, Card, Notice, Tag, Time } from "../ui";

type OsvMirror = ResponseOf<"/intelligence/osv-mirror", "get">;
type OsvBootstrap = ResponseOf<"/intelligence/osv-mirror/bootstrap", "post">;
type AirgapImport = ResponseOf<"/airgap/import", "post">;

function parseEcosystemList(raw: string): string[] {
	return [
		...new Set(
			raw
				.split(",")
				.map((value) => value.trim())
				.filter(Boolean),
		),
	];
}

function statusTone(status: string): "ok" | "live" | "warn" | "err" | "outline" {
	if (status === "ready") return "ok";
	if (status === "running") return "live";
	if (status === "failed") return "err";
	return "outline";
}

export function OsvMirrorCard({
	canAdmin,
	offlineMode,
}: {
	canAdmin: boolean;
	offlineMode: boolean;
}) {
	const qc = useQueryClient();
	const [ecosystemsInput, setEcosystemsInput] = useState("");
	const [notice, setNotice] = useState<{ tone: "ok" | "err" | "warn"; message: string } | null>(
		null,
	);
	const [pollUntil, setPollUntil] = useState(0);

	const query = useQuery({
		queryKey: ["intelligence-osv-mirror"],
		queryFn: () => api.get<OsvMirror>("/intelligence/osv-mirror"),
		refetchInterval: (q) => {
			const running = (q.state.data?.ecosystems ?? []).some((eco) => eco.status === "running");
			return running || Date.now() < pollUntil ? 2500 : false;
		},
	});

	useEffect(() => {
		if (pollUntil <= 0) return;
		const remaining = Math.max(0, pollUntil - Date.now());
		const timer = window.setTimeout(() => setPollUntil(0), remaining + 100);
		return () => window.clearTimeout(timer);
	}, [pollUntil]);

	const bootstrap = useMutation({
		mutationFn: (ecosystems: string[]) =>
			api.post<OsvBootstrap>(
				"/intelligence/osv-mirror/bootstrap",
				ecosystems.length > 0 ? { ecosystems } : {},
			),
		onSuccess: (res) => {
			setNotice({
				tone: "ok",
				message: `OSV mirror bootstrap started for ${res.ecosystems.join(", ")}${res.offline_mode ? " in sovereign offline mode" : ""}. The status below refreshes while the sync runs.`,
			});
			setPollUntil(Date.now() + 30000);
			void qc.invalidateQueries({ queryKey: ["intelligence-osv-mirror"] });
		},
		onError: (err) => {
			setNotice({
				tone: "err",
				message: apiErrorMessage(err, "Could not start the OSV mirror bootstrap."),
			});
			void qc.invalidateQueries({ queryKey: ["intelligence-osv-mirror"] });
		},
	});

	const status = query.data;
	const running = (status?.ecosystems ?? []).some((eco) => eco.status === "running");
	const configuredNames = (status?.ecosystems ?? [])
		.filter((eco) => eco.configured)
		.map((eco) => eco.ecosystem);

	const submit = (e: FormEvent) => {
		e.preventDefault();
		if (!canAdmin || bootstrap.isPending) return;
		setNotice(null);
		bootstrap.mutate(parseEcosystemList(ecosystemsInput));
	};

	return (
		<Card
			title="OSV mirror bootstrap"
			sub="Populate the local advisory mirror from a one-shot sync"
			testId="osv-mirror-bootstrap-card"
			actions={
				<Tag tone={offlineMode || status?.offline_mode ? "warn" : "outline"}>
					{offlineMode || status?.offline_mode ? "Offline mode" : "Online"}
				</Tag>
			}
		>
			<div className="pad aut-sovereignty">
				{query.isError ? (
					<Notice tone="err">
						{apiErrorMessage(query.error, "Could not load local OSV mirror status.")}
					</Notice>
				) : query.isLoading || !status ? (
					<p className="note">Loading local OSV mirror status...</p>
				) : (
					<>
						<div className="aut-mirror-meta">
							<span>
								Source: <code className="pn-mono">{status.source || "not configured"}</code>
							</span>
							<span className="muted">
								{status.sync_allowed
									? "Background mirror sync is allowed."
									: status.offline_mode
										? "Offline mode permits only a local file:// mirror source."
										: "Background mirror sync is not allowed by configuration."}
							</span>
						</div>
						{status.ecosystems.length === 0 ? (
							<p className="note">
								No OSV ecosystems are configured yet. Enter ecosystem names below or configure
								PARCELOT_OSV_MIRROR_ECOSYSTEMS.
							</p>
						) : (
							<ul className="aut-mirror-list" aria-label="OSV mirror ecosystems">
								{status.ecosystems.map((eco) => (
									<li key={eco.ecosystem}>
										<span className="aut-mirror-eco">
											<code className="pn-mono">{eco.ecosystem}</code>
											{!eco.configured && <span className="muted text-[12px]">not configured</span>}
										</span>
										<Tag tone={statusTone(eco.status)}>{eco.status}</Tag>
										<span className="muted text-[12px] num">
											{eco.record_count.toLocaleString()} records
										</span>
										{eco.last_error && (
											<span className="errtext text-[12px]">{eco.last_error}</span>
										)}
									</li>
								))}
							</ul>
						)}
					</>
				)}

				<form className="aut-mirror-form" onSubmit={submit}>
					<Field
						label="Ecosystems (optional)"
						hint={
							configuredNames.length > 0
								? `Leave blank to use configured ecosystems: ${configuredNames.join(", ")}. Comma-separated names override the list.`
								: "Comma-separated OSV ecosystem names, for example npm, PyPI. Leave blank to use server configuration."
						}
					>
						<input
							className="input"
							value={ecosystemsInput}
							onChange={(e) => setEcosystemsInput(e.target.value)}
							placeholder={configuredNames.join(", ") || "npm, PyPI"}
							autoComplete="off"
							spellCheck={false}
							disabled={!canAdmin || bootstrap.isPending}
						/>
					</Field>
					<div className="aut-form-actions">
						<Button
							type="submit"
							size="sm"
							variant="primary"
							data-testid="osv-mirror-bootstrap-button"
							disabled={!canAdmin || bootstrap.isPending || running}
						>
							{bootstrap.isPending || running ? "Mirror sync running…" : "Bootstrap OSV mirror"}
						</Button>
						{running && (
							<span className="muted text-[12px]">Sync in progress; polling status.</span>
						)}
						{!canAdmin && (
							<span className="muted text-[12px]">
								An admin or owner role is required to start the mirror bootstrap.
							</span>
						)}
					</div>
				</form>
				{notice && <Notice tone={notice.tone}>{notice.message}</Notice>}
				{query.isSuccess && !running && bootstrap.isIdle && notice === null && (
					<p className="cell-sub">Status refreshes automatically while a bootstrap is running.</p>
				)}
			</div>
		</Card>
	);
}

export function AirgapCard({ canAdmin }: { canAdmin: boolean }) {
	const qc = useQueryClient();
	const [privateKey, setPrivateKey] = useState("");
	const [exportEcosystems, setExportEcosystems] = useState("");
	const [exportPending, setExportPending] = useState(false);
	const [exportNotice, setExportNotice] = useState<{
		tone: "ok" | "err";
		message: string;
	} | null>(null);

	const [bundleFile, setBundleFile] = useState<File | null>(null);
	const [publicKey, setPublicKey] = useState("");
	const [importPending, setImportPending] = useState(false);
	const [importNotice, setImportNotice] = useState<{
		tone: "ok" | "err";
		message: string;
	} | null>(null);
	const [importResult, setImportResult] = useState<AirgapImport | null>(null);
	const [fileInputKey, setFileInputKey] = useState(0);

	const exportBundle = async (e: FormEvent) => {
		e.preventDefault();
		if (!canAdmin || exportPending) return;
		setExportNotice(null);
		if (!privateKey.trim()) {
			setExportNotice({
				tone: "err",
				message: "Paste an Ed25519 private key PEM to sign the bundle.",
			});
			return;
		}
		setExportPending(true);
		try {
			const ecosystems = parseEcosystemList(exportEcosystems);
			const res = await fetch("/api/v1/airgap/export", {
				method: "POST",
				credentials: "include",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					private_key_pem: privateKey,
					...(ecosystems.length > 0 ? { ecosystems } : {}),
				}),
			});
			if (!res.ok) {
				const data = (await res.json().catch(() => null)) as {
					error?: { message?: string };
				} | null;
				throw new Error(
					data?.error?.message ?? `Could not export the air-gap bundle (HTTP ${res.status}).`,
				);
			}
			const blob = await res.blob();
			if (blob.size === 0) throw new Error("Export returned an empty bundle.");
			const disposition = res.headers.get("content-disposition") ?? "";
			const match = /filename="?([^";]+)"?/i.exec(disposition);
			const filename = match?.[1]
				? decodeURIComponent(match[1].replaceAll('"', ""))
				: `parcelot-airgap-${new Date().toISOString().slice(0, 10)}.tar.gz`;
			const url = URL.createObjectURL(blob);
			const link = document.createElement("a");
			link.href = url;
			link.download = filename;
			document.body.appendChild(link);
			link.click();
			link.remove();
			window.setTimeout(() => URL.revokeObjectURL(url), 1000);
			const keyId = res.headers.get("x-parcelot-airgap-key-id");
			const files = res.headers.get("x-parcelot-airgap-files");
			setExportNotice({
				tone: "ok",
				message: `Downloaded ${filename}${keyId ? ` signed by key ${keyId}` : ""}${files ? ` (${files} payload ${files === "1" ? "file" : "files"})` : ""}.`,
			});
			setPrivateKey("");
		} catch (err) {
			setExportNotice({
				tone: "err",
				message: err instanceof Error ? err.message : "Could not export the air-gap bundle.",
			});
		} finally {
			setExportPending(false);
		}
	};

	const importBundle = async (e: FormEvent) => {
		e.preventDefault();
		if (!canAdmin || importPending) return;
		setImportNotice(null);
		if (!bundleFile) {
			setImportNotice({ tone: "err", message: "Choose a signed air-gap bundle file to import." });
			return;
		}
		if (!publicKey.trim()) {
			setImportNotice({
				tone: "err",
				message: "Paste the Ed25519 public key PEM to verify the bundle.",
			});
			return;
		}
		setImportPending(true);
		setImportResult(null);
		try {
			const form = new FormData();
			form.append("public_key_pem", publicKey);
			form.append("bundle", bundleFile, bundleFile.name);
			const res = await fetch("/api/v1/airgap/import", {
				method: "POST",
				credentials: "include",
				body: form,
			});
			if (!res.ok) {
				const data = (await res.json().catch(() => null)) as {
					error?: { message?: string };
				} | null;
				throw new Error(
					data?.error?.message ?? `Could not import the air-gap bundle (HTTP ${res.status}).`,
				);
			}
			const data = (await res.json()) as AirgapImport;
			setImportResult(data);
			const totalRecords = data.ecosystems.reduce((sum, eco) => sum + eco.records, 0);
			setImportNotice({
				tone: "ok",
				message: `Verified and imported bundle signed by key ${data.manifest.key_id}: ${totalRecords.toLocaleString()} records across ${data.ecosystems.length} ${data.ecosystems.length === 1 ? "ecosystem" : "ecosystems"}.`,
			});
			setPublicKey("");
			setBundleFile(null);
			setFileInputKey((n) => n + 1);
			void qc.invalidateQueries({ queryKey: ["intelligence-osv-mirror"] });
		} catch (err) {
			setImportNotice({
				tone: "err",
				message: err instanceof Error ? err.message : "Could not import the air-gap bundle.",
			});
		} finally {
			setImportPending(false);
		}
	};

	return (
		<Card
			title="Signed air-gap bundles"
			sub="Export local OSV mirror records as an Ed25519-signed tar.gz archive, or verify an archive before importing"
			testId="airgap-card"
		>
			<div className="pad aut-sovereignty">
				{!canAdmin && (
					<Notice tone="warn">
						Air-gap bundle export and import require an admin or owner role.
					</Notice>
				)}
				<section className="aut-airgap-section" aria-labelledby="airgap-export-heading">
					<h3 id="airgap-export-heading">Export signed bundle</h3>
					<p className="note">
						The private key signs the manifest in your browser request and is never stored by
						Parcelot. Export uses stored OSV mirror records only.
					</p>
					<form className="aut-mirror-form" onSubmit={(e) => void exportBundle(e)}>
						<Field
							label="Private key PEM (Ed25519)"
							hint="Required for this request only; cleared after export. Not written to local storage."
						>
							<textarea
								className="input aut-key-area"
								value={privateKey}
								onChange={(e) => setPrivateKey(e.target.value)}
								rows={3}
								placeholder="-----BEGIN PRIVATE KEY-----"
								autoComplete="off"
								autoCorrect="off"
								autoCapitalize="off"
								spellCheck={false}
								disabled={!canAdmin || exportPending}
							/>
						</Field>
						<Field
							label="Ecosystems (optional)"
							hint="Comma-separated names. Leave blank for configured or stored ecosystems."
						>
							<input
								className="input"
								value={exportEcosystems}
								onChange={(e) => setExportEcosystems(e.target.value)}
								placeholder="npm, PyPI"
								autoComplete="off"
								spellCheck={false}
								disabled={!canAdmin || exportPending}
							/>
						</Field>
						<div className="aut-form-actions">
							<Button
								type="submit"
								size="sm"
								variant="primary"
								data-testid="airgap-export-button"
								disabled={!canAdmin || exportPending}
							>
								{exportPending ? "Exporting…" : "Export signed bundle"}
							</Button>
						</div>
					</form>
					{exportNotice && <Notice tone={exportNotice.tone}>{exportNotice.message}</Notice>}
				</section>

				<section className="aut-airgap-section" aria-labelledby="airgap-import-heading">
					<h3 id="airgap-import-heading">Import signed bundle</h3>
					<p className="note">
						Parcelot verifies the Ed25519 signature and every payload digest before importing any
						record.
					</p>
					<form className="aut-mirror-form" onSubmit={(e) => void importBundle(e)}>
						<Field label="Bundle file (.tar.gz)" hint="Signed air-gap bundle, up to 64 MiB.">
							<input
								key={fileInputKey}
								className="input aut-file-input"
								type="file"
								accept=".tar.gz,.tgz,.gz,application/gzip"
								aria-label="Air-gap bundle file"
								onChange={(e) => setBundleFile(e.target.files?.[0] ?? null)}
								disabled={!canAdmin || importPending}
							/>
						</Field>
						<Field
							label="Public key PEM (Ed25519)"
							hint="Used to verify the bundle signature; not stored."
						>
							<textarea
								className="input aut-key-area"
								value={publicKey}
								onChange={(e) => setPublicKey(e.target.value)}
								rows={3}
								placeholder="-----BEGIN PUBLIC KEY-----"
								autoComplete="off"
								autoCorrect="off"
								autoCapitalize="off"
								spellCheck={false}
								disabled={!canAdmin || importPending}
							/>
						</Field>
						<div className="aut-form-actions">
							<Button
								type="submit"
								size="sm"
								variant="primary"
								data-testid="airgap-import-button"
								disabled={!canAdmin || importPending}
							>
								{importPending ? "Verifying and importing…" : "Verify and import bundle"}
							</Button>
						</div>
					</form>
					{importNotice && <Notice tone={importNotice.tone}>{importNotice.message}</Notice>}
					{importResult && (
						<div className="aut-airgap-result" data-testid="airgap-import-result">
							<div className="row-actions">
								<b>Verified manifest</b>
								<Tag tone="ok">{importResult.status}</Tag>
							</div>
							<dl className="aut-airgap-meta">
								<div>
									<dt>Key id</dt>
									<dd>
										<code className="pn-mono">{importResult.manifest.key_id}</code>
									</dd>
								</div>
								<div>
									<dt>Schema</dt>
									<dd>
										<code className="pn-mono">{importResult.manifest.schema}</code>
									</dd>
								</div>
								<div>
									<dt>Created</dt>
									<dd>
										<Time value={importResult.manifest.created_at} />
									</dd>
								</div>
								<div>
									<dt>Payload files</dt>
									<dd className="num">{importResult.manifest.files.length.toLocaleString()}</dd>
								</div>
							</dl>
							<ul className="aut-mirror-list" aria-label="Imported ecosystems">
								{importResult.ecosystems.map((eco) => (
									<li key={eco.ecosystem}>
										<code className="pn-mono">{eco.ecosystem}</code>
										<span className="num">
											{eco.records.toLocaleString()} {eco.records === 1 ? "record" : "records"}
										</span>
										{eco.last_modified && (
											<span className="muted text-[12px]">
												last modified <Time value={eco.last_modified} />
											</span>
										)}
									</li>
								))}
							</ul>
						</div>
					)}
				</section>
			</div>
		</Card>
	);
}
