import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { api, type ResponseOf } from "../lib/api";
import { Tag } from "./ui";

type ConfidenceResponse = ResponseOf<"/upgrade-confidence", "get">;
type Facts = ConfidenceResponse["facts"];
type OtherRepository = Facts["other_repositories"][number];

const UPDATE_TYPE_LABEL: Record<string, string> = {
	major: "Major bump",
	minor: "Minor bump",
	patch: "Patch bump",
	none: "Same version",
	downgrade: "Downgrade",
	unknown: "Unknown distance",
};

function formatAge(releasedAt: string): string {
	const then = new Date(releasedAt).getTime();
	const days = Math.floor((Date.now() - then) / 86_400_000);
	if (days < 0) return "release date in the future";
	if (days === 0) return "released today";
	if (days === 1) return "released yesterday";
	if (days < 30) return `released ${days} days ago`;
	if (days < 365) {
		const months = Math.floor(days / 30);
		return `released ${months} ${months === 1 ? "month" : "months"} ago`;
	}
	const years = Math.floor(days / 365);
	return `released ${years} ${years === 1 ? "year" : "years"} ago`;
}

function repoSummary(records: OtherRepository[]): string {
	const first = records[0];
	if (!first) return "";
	return records.length === 1
		? first.repo_full_name
		: `${first.repo_full_name} +${records.length - 1}`;
}

/** Factual upgrade-confidence signals for one package upgrade: semver
 * distance, target release age, and whether the same upgrade has PR evidence
 * in another tracked repository. Facts only; no invented score. */
export function ConfidenceFacts({
	ecosystem,
	packageName,
	fromVersion,
	toVersion,
	excludeProjectID,
}: {
	ecosystem: string;
	packageName: string;
	fromVersion: string;
	toVersion: string;
	excludeProjectID?: string;
}) {
	const query = useQuery({
		queryKey: [
			"upgrade-confidence",
			ecosystem,
			packageName,
			fromVersion,
			toVersion,
			excludeProjectID ?? "",
		],
		queryFn: () => {
			const params = new URLSearchParams({
				ecosystem,
				package_name: packageName,
				from_version: fromVersion,
				to_version: toVersion,
			});
			if (excludeProjectID) params.set("exclude_project_id", excludeProjectID);
			return api.get<ConfidenceResponse>(`/upgrade-confidence?${params.toString()}`);
		},
		staleTime: 5 * 60_000,
		retry: 1,
	});

	if (query.isLoading) {
		return <span className="note">Checking upgrade facts…</span>;
	}
	if (query.error || !query.data) {
		// Facts are additive; a fetch failure must not block the surrounding UI.
		return null;
	}

	const facts: Facts = query.data.facts;
	const distance = facts.semver_distance;
	const tags: ReactNode[] = [];

	if (distance.parseable) {
		const label = UPDATE_TYPE_LABEL[distance.update_type] ?? distance.update_type;
		const detail =
			distance.update_type === "major" && distance.majors_behind > 1
				? `${label} (${distance.majors_behind} majors)`
				: distance.update_type === "minor" && distance.minors_behind > 1
					? `${label} (${distance.minors_behind} minors)`
					: distance.update_type === "patch" && distance.patches_behind > 1
						? `${label} (${distance.patches_behind} patches)`
						: label;
		tags.push(
			<Tag
				key="distance"
				tone={
					distance.update_type === "major"
						? "warn"
						: distance.update_type === "downgrade"
							? "err"
							: "outline"
				}
			>
				{detail}
			</Tag>,
		);
	} else {
		tags.push(
			<Tag key="distance" tone="outline">
				Version distance unknown
			</Tag>,
		);
	}

	if (facts.release_age?.released_at) {
		tags.push(
			<Tag key="age" tone="outline">
				{formatAge(facts.release_age.released_at)}
			</Tag>,
		);
	} else {
		tags.push(
			<Tag key="age" tone="outline">
				Release age unknown
			</Tag>,
		);
	}

	const merged = facts.other_repositories.filter((r) => r.status === "merged");
	const opened = facts.other_repositories.filter((r) => r.status === "pr_opened");
	if (merged.length > 0) {
		tags.push(
			<Tag key="merged" tone="ok" title={merged.map((r) => r.repo_full_name).join(", ")}>
				Merged in {repoSummary(merged)}
			</Tag>,
		);
	} else {
		tags.push(
			<Tag key="merged" tone="outline">
				No merged PR recorded elsewhere
			</Tag>,
		);
	}
	if (opened.length > 0) {
		tags.push(
			<Tag key="opened" tone="live" title={opened.map((r) => r.repo_full_name).join(", ")}>
				PR opened in {repoSummary(opened)} (not merged)
			</Tag>,
		);
	}

	return (
		<div className="row-actions flex-wrap" data-testid="confidence-facts">
			{tags}
		</div>
	);
}
