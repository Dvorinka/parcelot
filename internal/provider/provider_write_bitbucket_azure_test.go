package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func readProviderFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

func readMultipartFields(r *http.Request) (map[string]string, error) {
	fields := map[string]string{}
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, err
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(part)
		if err != nil {
			return nil, err
		}
		fields[part.FormName()] = string(data)
	}
	return fields, nil
}

func TestBitbucketCloudWrites(t *testing.T) {
	prFixture := readProviderFixture(t, "bitbucket_cloud_pull_request.json")
	prDeclined := readProviderFixture(t, "bitbucket_cloud_pull_request_declined.json")
	issueFixture := readProviderFixture(t, "bitbucket_cloud_issue.json")
	issueResolved := readProviderFixture(t, "bitbucket_cloud_issue_resolved.json")

	var branchExists, prOpen, branchDeleted bool
	var branchBody, prCreated, prUpdated, statusBody map[string]any
	var issueCreated, issueUpdated, commentBody, issueCommentBody map[string]any
	var srcFields map[string]string
	var multipartErr error
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/2.0/repositories/acme/app/refs/branches/main" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "main", "target": map[string]any{"hash": testCommitSHA}})
		case p == "/2.0/repositories/acme/app/refs/branches/parcelot/security/app" && r.Method == http.MethodGet:
			if !branchExists {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "parcelot/security/app"})
		case p == "/2.0/repositories/acme/app/refs/branches/parcelot/security/app" && r.Method == http.MethodDelete:
			branchDeleted = true
			w.WriteHeader(http.StatusNoContent)
		case p == "/2.0/repositories/acme/app/refs/branches" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&branchBody)
			branchExists = true
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "parcelot/security/app"})
		case p == "/2.0/repositories/acme/app/src" && r.Method == http.MethodPost:
			srcFields, multipartErr = readMultipartFields(r)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"hash":"` + testCommitSHA + `"}`))
		case p == "/2.0/repositories/acme/app/src/main/go.mod" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte("module cloud\n"))
		case p == "/2.0/repositories/acme/app/pullrequests" && r.Method == http.MethodGet:
			if !prOpen {
				_ = json.NewEncoder(w).Encode(map[string]any{"values": []any{}})
				return
			}
			_, _ = w.Write([]byte(`{"values":[` + string(prFixture) + `]}`))
		case p == "/2.0/repositories/acme/app/pullrequests" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&prCreated)
			prOpen = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(prFixture)
		case p == "/2.0/repositories/acme/app/pullrequests/7" && r.Method == http.MethodGet:
			_, _ = w.Write(prFixture)
		case p == "/2.0/repositories/acme/app/pullrequests/7" && r.Method == http.MethodPut:
			_ = json.NewDecoder(r.Body).Decode(&prUpdated)
			_, _ = w.Write(prFixture)
		case p == "/2.0/repositories/acme/app/pullrequests/7/decline" && r.Method == http.MethodPost:
			_, _ = w.Write(prDeclined)
		case p == "/2.0/repositories/acme/app/pullrequests/7/comments" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&commentBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case p == "/2.0/repositories/acme/app/issues" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"values":[` + string(issueFixture) + `]}`))
		case p == "/2.0/repositories/acme/app/issues" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&issueCreated)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(issueFixture)
		case p == "/2.0/repositories/acme/app/issues/42" && r.Method == http.MethodGet:
			_, _ = w.Write(issueFixture)
		case p == "/2.0/repositories/acme/app/issues/42" && r.Method == http.MethodPut:
			_ = json.NewDecoder(r.Body).Decode(&issueUpdated)
			_, _ = w.Write(issueResolved)
		case p == "/2.0/repositories/acme/app/issues/42/comments" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&issueCommentBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 2})
		case p == "/2.0/repositories/acme/app/commit/"+testCommitSHA+"/statuses/build" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&statusBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": statusBody["state"]})
		default:
			t.Logf("unexpected bitbucket cloud request %s %s", r.Method, p)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client, err := NewBitbucketClient(srv.URL+"/2.0", "app-pass", "acme")
	if err != nil {
		t.Fatal(err)
	}
	if client.isDC {
		t.Fatal("cloud client detected as Data Center")
	}
	text, err := client.GetFileContent(ctx, "acme", "app", "go.mod", "main")
	if err != nil || text != "module cloud\n" {
		t.Fatalf("GetFileContent = %q, %v", text, err)
	}

	in := ChangeRequestInput{
		Owner: "acme", Repo: "app", BaseBranch: "main", Branch: "parcelot/security/app",
		Title: "fix go.mod", Body: "bumps vulnerable dependency", CommitMessage: "fix deps",
		Files: map[string]string{"go.mod": "module cloud2\n"},
	}
	cr, updated, err := client.CreateOrUpdateChangeRequest(ctx, in)
	if err != nil || updated || cr.Number != 7 || cr.State != "open" || cr.HTMLURL == "" || cr.HeadRef != in.Branch {
		t.Fatalf("CreateOrUpdateChangeRequest(create) = %+v updated=%v err=%v", cr, updated, err)
	}
	if multipartErr != nil {
		t.Fatalf("cloud multipart: %v", multipartErr)
	}
	if branchBody["name"] != in.Branch {
		t.Fatalf("cloud branch create body = %+v", branchBody)
	}
	target, _ := branchBody["target"].(map[string]any)
	if target["hash"] != testCommitSHA {
		t.Fatalf("cloud branch target = %+v", branchBody)
	}
	if srcFields["message"] != "fix deps" || srcFields["branch"] != in.Branch || srcFields["go.mod"] != "module cloud2\n" {
		t.Fatalf("cloud multipart fields = %+v", srcFields)
	}
	if prCreated["title"] != "fix go.mod" {
		t.Fatalf("cloud PR create body = %+v", prCreated)
	}
	srcBranch, _ := prCreated["source"].(map[string]any)["branch"].(map[string]any)
	dstBranch, _ := prCreated["destination"].(map[string]any)["branch"].(map[string]any)
	if srcBranch["name"] != in.Branch || dstBranch["name"] != "main" {
		t.Fatalf("cloud PR refs = %+v", prCreated)
	}

	in.Title = "fix go.mod again"
	cr, updated, err = client.CreateOrUpdateChangeRequest(ctx, in)
	if err != nil || !updated || cr.Number != 7 {
		t.Fatalf("CreateOrUpdateChangeRequest(update) = %+v updated=%v err=%v", cr, updated, err)
	}
	if prUpdated["title"] != "fix go.mod again" {
		t.Fatalf("cloud PR update body = %+v", prUpdated)
	}

	got, err := client.GetChangeRequest(ctx, "acme", "app", 7)
	if err != nil || got.Number != 7 || got.State != "open" {
		t.Fatalf("GetChangeRequest = %+v, %v", got, err)
	}
	closed, err := client.CloseChangeRequest(ctx, "acme", "app", 7)
	if err != nil || closed.State != "closed" || closed.Merged {
		t.Fatalf("CloseChangeRequest = %+v, %v", closed, err)
	}
	if err := client.CreateChangeRequestComment(ctx, "acme", "app", 7, "gate: fail"); err != nil {
		t.Fatal(err)
	}
	if commentBody["content"].(map[string]any)["raw"] != "gate: fail" {
		t.Fatalf("cloud PR comment body = %+v", commentBody)
	}

	iss, err := client.CreateIssue(ctx, IssueInput{Owner: "acme", Repo: "app", Title: "Security finding in go.mod", Body: "bumps vulnerable dependency"})
	if err != nil || iss.Number != 42 || iss.State != "open" {
		t.Fatalf("CreateIssue = %+v, %v", iss, err)
	}
	if issueCreated["title"] != "Security finding in go.mod" {
		t.Fatalf("cloud issue create body = %+v", issueCreated)
	}
	upd, err := client.UpdateIssue(ctx, IssueUpdateInput{Owner: "acme", Repo: "app", Number: 42, State: "closed"})
	if err != nil || upd.State != "closed" {
		t.Fatalf("UpdateIssue = %+v, %v", upd, err)
	}
	if issueUpdated["state"] != "resolved" {
		t.Fatalf("cloud issue update body = %+v", issueUpdated)
	}
	list, err := client.ListIssues(ctx, "acme", "app", "", "open")
	if err != nil || len(list) != 1 || list[0].Number != 42 {
		t.Fatalf("ListIssues = %+v, %v", list, err)
	}
	if err := client.CreateIssueComment(ctx, "acme", "app", 42, "tracked"); err != nil {
		t.Fatal(err)
	}
	if issueCommentBody["content"].(map[string]any)["raw"] != "tracked" {
		t.Fatalf("cloud issue comment body = %+v", issueCommentBody)
	}

	if err := client.CreateCommitStatus(ctx, CommitStatusInput{
		Owner: "acme", Repo: "app", SHA: testCommitSHA, State: "success",
		TargetURL: "https://parcelot.example/scan/1", Description: "scan clean", Context: "parcelot/security-scan",
	}); err != nil {
		t.Fatal(err)
	}
	if statusBody["state"] != "SUCCESSFUL" || statusBody["key"] != "parcelot/security-scan" || statusBody["url"] != "https://parcelot.example/scan/1" {
		t.Fatalf("cloud status body = %+v", statusBody)
	}
	res, err := client.CreateOrUpdateCheckRun(ctx, CheckRunInput{
		Owner: "acme", Repo: "app", Name: "parcelot/policy-gate", SHA: testCommitSHA,
		Conclusion: "failure", Title: "Parcelot policy gate: fail", Summary: "bad", TargetURL: "https://parcelot.example/gate",
	})
	if err != nil || res.Conclusion != "failure" || res.Status != "completed" {
		t.Fatalf("CreateOrUpdateCheckRun = %+v, %v", res, err)
	}
	if statusBody["state"] != "FAILED" || statusBody["key"] != "parcelot/policy-gate" || statusBody["description"] != "bad" {
		t.Fatalf("cloud check-run fallback body = %+v", statusBody)
	}
	if err := client.DeleteBranch(ctx, "acme", "app", in.Branch); err != nil || !branchDeleted {
		t.Fatalf("DeleteBranch err=%v deleted=%v", err, branchDeleted)
	}
}

func TestBitbucketDataCenterWrites(t *testing.T) {
	prFixture := readProviderFixture(t, "bitbucket_dc_pull_request.json")
	prDeclined := readProviderFixture(t, "bitbucket_dc_pull_request_declined.json")

	var branchExists, prOpen, branchDeleted bool
	var branchBody, prCreated, prUpdated, declineBody, statusBody, commentBody, deleteBody map[string]any
	var browseFields map[string]string
	var multipartErr error
	var declineVersion string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		const repoBase = "/rest/api/1.0/projects/PRJ/repos/app"
		switch {
		case p == repoBase+"/branches/main" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"latestCommit": testCommitSHA})
		case p == repoBase+"/branches/parcelot/security/app" && r.Method == http.MethodGet:
			if !branchExists {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "refs/heads/parcelot/security/app"})
		case p == repoBase+"/branches" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&branchBody)
			branchExists = true
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "refs/heads/parcelot/security/app"})
		case p == repoBase+"/browse/go.mod" && r.Method == http.MethodPut:
			browseFields, multipartErr = readMultipartFields(r)
			_ = json.NewEncoder(w).Encode(map[string]any{"path": "go.mod", "commits": []map[string]any{{"id": testCommitSHA}}})
		case p == repoBase+"/pull-requests" && r.Method == http.MethodGet:
			if !prOpen {
				_ = json.NewEncoder(w).Encode(map[string]any{"values": []any{}, "isLastPage": true})
				return
			}
			_, _ = w.Write([]byte(`{"values":[` + string(prFixture) + `],"isLastPage":true}`))
		case p == repoBase+"/pull-requests" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&prCreated)
			prOpen = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(prFixture)
		case p == repoBase+"/pull-requests/11" && r.Method == http.MethodPut:
			_ = json.NewDecoder(r.Body).Decode(&prUpdated)
			_, _ = w.Write(prFixture)
		case p == repoBase+"/pull-requests/11" && r.Method == http.MethodGet:
			_, _ = w.Write(prFixture)
		case p == repoBase+"/pull-requests/11/decline" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&declineBody)
			declineVersion = r.URL.Query().Get("version")
			_, _ = w.Write(prDeclined)
		case p == repoBase+"/pull-requests/11/comments" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&commentBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case p == repoBase+"/commits/"+testCommitSHA+"/builds" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&statusBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"key": statusBody["key"]})
		case p == "/rest/branch-utils/1.0/projects/PRJ/repos/app/branches" && r.Method == http.MethodDelete:
			_ = json.NewDecoder(r.Body).Decode(&deleteBody)
			branchDeleted = true
			w.WriteHeader(http.StatusNoContent)
		case p == repoBase+"/raw/go.mod" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte("module dc\n"))
		default:
			t.Logf("unexpected bitbucket dc request %s %s", r.Method, p)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client, err := NewBitbucketClient(srv.URL, "dc-pat", "PRJ")
	if err != nil {
		t.Fatal(err)
	}
	if !client.isDC {
		t.Fatal("DC client not detected as Data Center")
	}
	text, err := client.GetFileContent(ctx, "PRJ", "app", "go.mod", "main")
	if err != nil || text != "module dc\n" {
		t.Fatalf("GetFileContent = %q, %v", text, err)
	}
	in := ChangeRequestInput{
		Owner: "PRJ", Repo: "app", BaseBranch: "main", Branch: "parcelot/security/app",
		Title: "fix go.mod", Body: "bumps vulnerable dependency", CommitMessage: "fix deps",
		Files: map[string]string{"go.mod": "module dc2\n"},
	}
	cr, updated, err := client.CreateOrUpdateChangeRequest(ctx, in)
	if err != nil || updated || cr.Number != 11 || cr.State != "open" || cr.HeadRef != in.Branch {
		t.Fatalf("CreateOrUpdateChangeRequest(create) = %+v updated=%v err=%v", cr, updated, err)
	}
	if cr.HTMLURL != srv.URL+"/projects/PRJ/repos/app/pull-requests/11" {
		t.Fatalf("dc PR html url = %q", cr.HTMLURL)
	}
	if multipartErr != nil {
		t.Fatalf("dc multipart: %v", multipartErr)
	}
	if branchBody["name"] != in.Branch || branchBody["startPoint"] != testCommitSHA {
		t.Fatalf("dc branch create body = %+v", branchBody)
	}
	if browseFields["content"] != "module dc2\n" || browseFields["message"] != "fix deps" || browseFields["branch"] != in.Branch {
		t.Fatalf("dc browse multipart = %+v", browseFields)
	}
	fromRef, _ := prCreated["fromRef"].(map[string]any)
	toRef, _ := prCreated["toRef"].(map[string]any)
	if fromRef["id"] != "refs/heads/"+in.Branch || toRef["id"] != "refs/heads/main" || prCreated["title"] != "fix go.mod" {
		t.Fatalf("dc PR create body = %+v", prCreated)
	}

	in.Title = "fix go.mod again"
	cr, updated, err = client.CreateOrUpdateChangeRequest(ctx, in)
	if err != nil || !updated || cr.Number != 11 {
		t.Fatalf("CreateOrUpdateChangeRequest(update) = %+v updated=%v err=%v", cr, updated, err)
	}
	if prUpdated["title"] != "fix go.mod again" || prUpdated["version"] != float64(1) {
		t.Fatalf("dc PR update body = %+v", prUpdated)
	}

	got, err := client.GetChangeRequest(ctx, "PRJ", "app", 11)
	if err != nil || got.Number != 11 || got.State != "open" {
		t.Fatalf("GetChangeRequest = %+v, %v", got, err)
	}
	closed, err := client.CloseChangeRequest(ctx, "PRJ", "app", 11)
	if err != nil || closed.State != "closed" || declineVersion != "1" || declineBody["version"] != float64(1) {
		t.Fatalf("CloseChangeRequest = %+v, %v version=%q body=%+v", closed, err, declineVersion, declineBody)
	}
	if err := client.CreateChangeRequestComment(ctx, "PRJ", "app", 11, "gate: fail"); err != nil {
		t.Fatal(err)
	}
	if commentBody["text"] != "gate: fail" {
		t.Fatalf("dc comment body = %+v", commentBody)
	}
	if err := client.CreateCommitStatus(ctx, CommitStatusInput{
		Owner: "PRJ", Repo: "app", SHA: testCommitSHA, State: "success",
		TargetURL: "https://parcelot.example/scan/1", Description: "scan clean", Context: "parcelot/security-scan",
	}); err != nil {
		t.Fatal(err)
	}
	if statusBody["state"] != "SUCCESSFUL" || statusBody["key"] != "parcelot/security-scan" || statusBody["url"] != "https://parcelot.example/scan/1" {
		t.Fatalf("dc status body = %+v", statusBody)
	}
	res, err := client.CreateOrUpdateCheckRun(ctx, CheckRunInput{
		Owner: "PRJ", Repo: "app", Name: "parcelot/policy-gate", SHA: testCommitSHA,
		Conclusion: "failure", Title: "Parcelot policy gate: fail", Summary: "bad", TargetURL: "https://parcelot.example/gate",
	})
	if err != nil || res.Conclusion != "failure" {
		t.Fatalf("CreateOrUpdateCheckRun = %+v, %v", res, err)
	}
	if statusBody["state"] != "FAILED" || statusBody["name"] != "parcelot/policy-gate" {
		t.Fatalf("dc check-run fallback body = %+v", statusBody)
	}
	if err := client.DeleteBranch(ctx, "PRJ", "app", in.Branch); err != nil || !branchDeleted {
		t.Fatalf("DeleteBranch err=%v deleted=%v", err, branchDeleted)
	}
	if deleteBody["name"] != in.Branch || deleteBody["dryRun"] != false {
		t.Fatalf("dc delete body = %+v", deleteBody)
	}

	if _, err := client.CreateIssue(ctx, IssueInput{Owner: "PRJ", Repo: "app", Title: "t", Body: "b"}); !IsWriteUnsupported(err) {
		t.Fatalf("dc CreateIssue err = %v, want ErrWriteUnsupported", err)
	}
	if _, err := client.ListIssues(ctx, "PRJ", "app", "", ""); !IsWriteUnsupported(err) {
		t.Fatalf("dc ListIssues err = %v, want ErrWriteUnsupported", err)
	}
	if _, err := client.GetIssue(ctx, "PRJ", "app", 1); !IsWriteUnsupported(err) {
		t.Fatalf("dc GetIssue err = %v, want ErrWriteUnsupported", err)
	}
	if _, err := client.UpdateIssue(ctx, IssueUpdateInput{Owner: "PRJ", Repo: "app", Number: 1, State: "closed"}); !IsWriteUnsupported(err) {
		t.Fatalf("dc UpdateIssue err = %v, want ErrWriteUnsupported", err)
	}
	if err := client.CreateIssueComment(ctx, "PRJ", "app", 1, "x"); !IsWriteUnsupported(err) {
		t.Fatalf("dc CreateIssueComment err = %v, want ErrWriteUnsupported", err)
	}
}

func TestAzureDevOpsWrites(t *testing.T) {
	prFixture := readProviderFixture(t, "azure_pull_request.json")
	prAbandoned := readProviderFixture(t, "azure_pull_request_abandoned.json")

	var branchExists, openPR, branchCreated, branchDeleted bool
	var refsCreateBody, refsDeleteBody []map[string]any
	var pushBody, prCreated, prPatch, statusBody, threadBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(":azure-pat"))
		if r.Header.Get("Authorization") != wantAuth {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		const repoBase = "/acme/Web/_apis/git/repositories/app"
		switch {
		case p == repoBase+"/items" && r.Method == http.MethodGet:
			if r.URL.Query().Get("path") == "/go.mod" && r.URL.Query().Get("includeContent") == "true" {
				_ = json.NewEncoder(w).Encode(map[string]any{"path": "/go.mod", "content": "module az\n"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
		case p == repoBase+"/refs" && r.Method == http.MethodGet:
			filter := r.URL.Query().Get("filter")
			switch filter {
			case "heads/main":
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{"name": "refs/heads/main", "objectId": testCommitSHA}}})
			case "heads/parcelot/security/app":
				value := []map[string]any{}
				if branchExists {
					value = append(value, map[string]any{"name": "refs/heads/parcelot/security/app", "objectId": testCommitSHA})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"value": value})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
			}
		case p == repoBase+"/refs" && r.Method == http.MethodPost:
			var updates []map[string]any
			_ = json.NewDecoder(r.Body).Decode(&updates)
			if len(updates) > 0 {
				if newObj, _ := updates[0]["newObjectId"].(string); newObj == azureZeroObjectID {
					branchDeleted = true
					refsDeleteBody = updates
					branchExists = false
				} else {
					branchCreated = true
					refsCreateBody = updates
					branchExists = true
				}
			}
			_ = json.NewEncoder(w).Encode(updates)
		case p == repoBase+"/pushes" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&pushBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"commits": []map[string]any{{"commitId": testCommitSHA}}})
		case p == repoBase+"/pullrequests" && r.Method == http.MethodGet:
			if !openPR {
				_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{}})
				return
			}
			_, _ = w.Write([]byte(`{"value":[` + string(prFixture) + `]}`))
		case p == repoBase+"/pullrequests" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&prCreated)
			openPR = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(prFixture)
		case p == repoBase+"/pullrequests/5" && r.Method == http.MethodPatch:
			_ = json.NewDecoder(r.Body).Decode(&prPatch)
			if prPatch["status"] == "abandoned" {
				_, _ = w.Write(prAbandoned)
				return
			}
			_, _ = w.Write(prFixture)
		case p == repoBase+"/pullrequests/5" && r.Method == http.MethodGet:
			_, _ = w.Write(prFixture)
		case p == repoBase+"/pullrequests/5/threads" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&threadBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case p == repoBase+"/commits/"+testCommitSHA+"/statuses" && r.Method == http.MethodPost:
			_ = json.NewDecoder(r.Body).Decode(&statusBody)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"state": statusBody["state"]})
		default:
			t.Logf("unexpected azure devops request %s %s", r.Method, p)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client, err := NewAzureDevOpsClient(srv.URL+"/acme", "azure-pat", "")
	if err != nil {
		t.Fatal(err)
	}
	text, err := client.GetFileContent(ctx, "Web", "app", "go.mod", "main")
	if err != nil || text != "module az\n" {
		t.Fatalf("GetFileContent = %q, %v", text, err)
	}
	in := ChangeRequestInput{
		Owner: "Web", Repo: "app", BaseBranch: "main", Branch: "parcelot/security/app",
		Title: "fix go.mod", Body: "bumps vulnerable dependency", CommitMessage: "fix deps",
		Files: map[string]string{"go.mod": "module az2\n"},
	}
	cr, updated, err := client.CreateOrUpdateChangeRequest(ctx, in)
	if err != nil || updated || cr.Number != 5 || cr.State != "open" || cr.HeadRef != in.Branch {
		t.Fatalf("CreateOrUpdateChangeRequest(create) = %+v updated=%v err=%v", cr, updated, err)
	}
	if cr.HTMLURL != srv.URL+"/acme/Web/_git/app/pullrequest/5" {
		t.Fatalf("azure PR html url = %q", cr.HTMLURL)
	}
	if !branchCreated || len(refsCreateBody) != 1 || refsCreateBody[0]["name"] != "refs/heads/"+in.Branch ||
		refsCreateBody[0]["oldObjectId"] != azureZeroObjectID || refsCreateBody[0]["newObjectId"] != testCommitSHA {
		t.Fatalf("azure refs create body = %+v created=%v", refsCreateBody, branchCreated)
	}
	refUpdates, _ := pushBody["refUpdates"].([]any)
	commits, _ := pushBody["commits"].([]any)
	if len(refUpdates) != 1 || len(commits) != 1 {
		t.Fatalf("azure push body = %+v", pushBody)
	}
	if refUpdates[0].(map[string]any)["name"] != "refs/heads/"+in.Branch || refUpdates[0].(map[string]any)["oldObjectId"] != testCommitSHA {
		t.Fatalf("azure push refUpdates = %+v", refUpdates)
	}
	commit := commits[0].(map[string]any)
	if commit["comment"] != "fix deps" {
		t.Fatalf("azure push comment = %+v", commit)
	}
	changes, _ := commit["changes"].([]any)
	change := changes[0].(map[string]any)
	newContent, _ := change["newContent"].(map[string]any)
	if len(changes) != 1 || change["changeType"] != "edit" || change["item"].(map[string]any)["path"] != "/go.mod" ||
		newContent["content"] != "module az2\n" || newContent["contentType"] != "rawtext" {
		t.Fatalf("azure push change = %+v", change)
	}
	if prCreated["sourceRefName"] != "refs/heads/"+in.Branch || prCreated["targetRefName"] != "refs/heads/main" || prCreated["title"] != "fix go.mod" {
		t.Fatalf("azure PR create body = %+v", prCreated)
	}

	in.Title = "fix go.mod again"
	cr, updated, err = client.CreateOrUpdateChangeRequest(ctx, in)
	if err != nil || !updated || cr.Number != 5 {
		t.Fatalf("CreateOrUpdateChangeRequest(update) = %+v updated=%v err=%v", cr, updated, err)
	}
	if prPatch["title"] != "fix go.mod again" {
		t.Fatalf("azure PR patch body = %+v", prPatch)
	}

	got, err := client.GetChangeRequest(ctx, "Web", "app", 5)
	if err != nil || got.Number != 5 || got.State != "open" {
		t.Fatalf("GetChangeRequest = %+v, %v", got, err)
	}
	closed, err := client.CloseChangeRequest(ctx, "Web", "app", 5)
	if err != nil || closed.State != "closed" || closed.Merged || prPatch["status"] != "abandoned" {
		t.Fatalf("CloseChangeRequest = %+v, %v patch=%+v", closed, err, prPatch)
	}
	if err := client.CreateChangeRequestComment(ctx, "Web", "app", 5, "gate: fail"); err != nil {
		t.Fatal(err)
	}
	comments, _ := threadBody["comments"].([]any)
	if len(comments) != 1 || comments[0].(map[string]any)["content"] != "gate: fail" || threadBody["status"] != "active" {
		t.Fatalf("azure comment thread body = %+v", threadBody)
	}
	if err := client.CreateCommitStatus(ctx, CommitStatusInput{
		Owner: "Web", Repo: "app", SHA: testCommitSHA, State: "success",
		TargetURL: "https://parcelot.example/scan/1", Description: "scan clean", Context: "parcelot/security-scan",
	}); err != nil {
		t.Fatal(err)
	}
	if statusBody["state"] != "succeeded" || statusBody["targetUrl"] != "https://parcelot.example/scan/1" ||
		statusBody["context"].(map[string]any)["name"] != "parcelot/security-scan" || statusBody["context"].(map[string]any)["genre"] != "continuous-integration" {
		t.Fatalf("azure status body = %+v", statusBody)
	}
	res, err := client.CreateOrUpdateCheckRun(ctx, CheckRunInput{
		Owner: "Web", Repo: "app", Name: "parcelot/policy-gate", SHA: testCommitSHA,
		Conclusion: "failure", Title: "Parcelot policy gate: fail", Summary: "bad", TargetURL: "https://parcelot.example/gate",
	})
	if err != nil || res.Conclusion != "failure" || res.Status != "completed" {
		t.Fatalf("CreateOrUpdateCheckRun = %+v, %v", res, err)
	}
	if statusBody["state"] != "failed" || statusBody["context"].(map[string]any)["name"] != "parcelot/policy-gate" {
		t.Fatalf("azure check-run fallback body = %+v", statusBody)
	}
	if err := client.DeleteBranch(ctx, "Web", "app", in.Branch); err != nil || !branchDeleted {
		t.Fatalf("DeleteBranch err=%v deleted=%v", err, branchDeleted)
	}
	if len(refsDeleteBody) != 1 || refsDeleteBody[0]["name"] != "refs/heads/"+in.Branch ||
		refsDeleteBody[0]["oldObjectId"] != testCommitSHA || refsDeleteBody[0]["newObjectId"] != azureZeroObjectID {
		t.Fatalf("azure refs delete body = %+v", refsDeleteBody)
	}

	if _, err := client.ListIssues(ctx, "Web", "app", "", ""); !IsWriteUnsupported(err) {
		t.Fatalf("azure ListIssues err = %v, want ErrWriteUnsupported", err)
	}
	if _, err := client.GetIssue(ctx, "Web", "app", 1); !IsWriteUnsupported(err) {
		t.Fatalf("azure GetIssue err = %v, want ErrWriteUnsupported", err)
	}
	if _, err := client.CreateIssue(ctx, IssueInput{Owner: "Web", Repo: "app", Title: "t", Body: "b"}); !IsWriteUnsupported(err) {
		t.Fatalf("azure CreateIssue err = %v, want ErrWriteUnsupported", err)
	}
	if _, err := client.UpdateIssue(ctx, IssueUpdateInput{Owner: "Web", Repo: "app", Number: 1, State: "closed"}); !IsWriteUnsupported(err) {
		t.Fatalf("azure UpdateIssue err = %v, want ErrWriteUnsupported", err)
	}
	if err := client.CreateIssueComment(ctx, "Web", "app", 1, "x"); !IsWriteUnsupported(err) {
		t.Fatalf("azure CreateIssueComment err = %v, want ErrWriteUnsupported", err)
	}
}
