import { Notice, PageHeader, PageLoading } from "../components/ui";
import { Tabs as ParcelTabs } from "../components/parcel";
import { useUpdatesController } from "../components/updates/controller";
import { UpdatesInbox } from "../components/updates/inbox";
import { UpdatesPlanning } from "../components/updates/planning";
import { UpdatesWorkers } from "../components/updates/workers";
import { UpdatesHistory } from "../components/updates/history";
import {
	RemediationEffectivenessStrip,
	StagedCampaignsCard,
} from "../components/updates/staged-campaigns";

export function UpdatesPage() {
	const controller = useUpdatesController();
	if (controller.loading) return <PageLoading />;
	const {
		actionFeedback,
		activeTab,
		prOpenedCount,
		proposed,
		requests,
		setActiveTab,
		workers,
		canAdmin,
	} = controller;
	return (
		<>
			<PageHeader
				title={
					proposed.length > 0
						? `${proposed.length} update${proposed.length === 1 ? "" : "s"} wait${proposed.length === 1 ? "s" : ""} for you.`
						: "Nothing is waiting for you."
				}
				desc={
					proposed.length > 0
						? "Read the change, then approve it. Approving opens a pull request. Merging stays with you."
						: `${prOpenedCount.toLocaleString()} pull request${prOpenedCount === 1 ? "" : "s"} opened from Parcelot updates. Plan a fix from any vulnerability to add work here.`
				}
				actions={
					<ParcelTabs<"inbox" | "planning" | "workers" | "history">
						label="Updates workspace tabs"
						value={activeTab}
						onChange={setActiveTab}
						options={[
							{ id: "inbox", label: "Inbox", count: proposed.length },
							{ id: "planning", label: "Planning" },
							{ id: "workers", label: "Workers", count: workers.length },
							{ id: "history", label: "History", count: requests.length },
						]}
					/>
				}
			/>

			{actionFeedback && <Notice tone={actionFeedback.tone}>{actionFeedback.message}</Notice>}

			<div style={{ marginBottom: "16px" }}>
				<RemediationEffectivenessStrip />
			</div>

			{/* ---- Inbox: things waiting for approval ---- */}
			{activeTab === "inbox" && <UpdatesInbox controller={controller} />}

			{activeTab === "planning" && canAdmin && (
				<div className="stack">
					<StagedCampaignsCard canWrite={canAdmin} />
					<UpdatesPlanning controller={controller} />
				</div>
			)}

			{activeTab === "workers" && <UpdatesWorkers controller={controller} />}

			{activeTab === "history" && <UpdatesHistory controller={controller} />}
		</>
	);
}
