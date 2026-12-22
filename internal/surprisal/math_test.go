package surprisal

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/knowthankyew/genesis-sentinel/internal/model"
	"github.com/knowthankyew/genesis-sentinel/internal/template"
)

// Golden fixture shared byte-for-byte with ml/tests/fixtures/surprisal_parity_golden.json
// (computed from ml/src/surprisal-service/service.py per Hazard et al., arXiv:2510.22809).
type parityGoldenFixture struct {
	SchemaVersion           int     `json:"schema_version"`
	ToleranceNats           float64 `json:"tolerance_nats"`
	LukaszykKarmowskiCases  []struct {
		D     float64 `json:"d"`
		Delta float64 `json:"delta"`
		Want  float64 `json:"want"`
	} `json:"lukaszyk_karmowski_cases"`
	MarginalSurprisalContCases []struct {
		X1    float64 `json:"x1"`
		X2    float64 `json:"x2"`
		Delta float64 `json:"delta"`
		Want  float64 `json:"want"`
	} `json:"marginal_surprisal_cont_cases"`
	JointCaseParity struct {
		ContKeys                []string             `json:"cont_keys"`
		NomKeys                 []string             `json:"nom_keys"`
		Baseline                []map[string]any     `json:"baseline"`
		ExpectedDeviations      map[string]float64   `json:"expected_deviations"`
		QueryNormal             map[string]any       `json:"query_normal"`
		QueryAnomalous          map[string]any       `json:"query_anomalous"`
		ExpectedNormalPairwise  []float64            `json:"expected_normal_pairwise"`
		ExpectedAnomalousPairwise []float64          `json:"expected_anomalous_pairwise"`
		ExpectedNormalKNN3      float64              `json:"expected_normal_knn3"`
		ExpectedAnomalousKNN3   float64              `json:"expected_anomalous_knn3"`
	} `json:"joint_case_parity"`
	SecurityLogCharacterFeatures []struct {
		Sample         string  `json:"sample"`
		Len            float64 `json:"len"`
		ShannonEntropy float64 `json:"shannon_entropy"`
		SymbolRatioX10 float64 `json:"symbol_ratio_x10"`
		DigitRatioX10  float64 `json:"digit_ratio_x10"`
		UpperRatioX10  float64 `json:"upper_ratio_x10"`
	} `json:"security_log_character_features"`
	VerifyResponseContract struct {
		RequiredKeys          []string       `json:"required_keys"`
		GoConsumedKeys        []string       `json:"go_consumed_keys"`
		SentinelWindowRequest map[string]any `json:"sentinel_window_request"`
	} `json:"verify_response_contract"`
}

func loadParityGoldenFixture(t *testing.T) parityGoldenFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "surprisal_parity_golden.json"))
	if err != nil {
		t.Fatalf("read shared parity fixture: %v", err)
	}
	var fix parityGoldenFixture
	if err := json.Unmarshal(raw, &fix); err != nil {
		t.Fatalf("decode shared parity fixture: %v", err)
	}
	if fix.SchemaVersion != 1 || len(fix.LukaszykKarmowskiCases) == 0 || len(fix.MarginalSurprisalContCases) == 0 {
		t.Fatalf("invalid parity fixture schema/cases: %+v", fix)
	}
	return fix
}

func splitCaseRecord(t *testing.T, m map[string]any, contKeys, nomKeys []string) (map[string]float64, CaseVector) {
	t.Helper()
	cont := make(map[string]float64, len(contKeys))
	nom := make(map[string]string, len(nomKeys))
	for _, k := range contKeys {
		v, ok := m[k].(float64)
		if !ok {
			t.Fatalf("missing numeric key %q in fixture record %+v", k, m)
		}
		cont[k] = v
	}
	for _, k := range nomKeys {
		v, ok := m[k].(string)
		if !ok {
			t.Fatalf("missing string key %q in fixture record %+v", k, m)
		}
		nom[k] = v
	}
	return cont, CaseVector{Continuous: cont, Nominal: nom}
}

func assertClose(t *testing.T, label string, got, want float64) {
	t.Helper()
	// Negated <= rejects NaN (whereas math.Abs(NaN) > tol evaluates to false).
	if !(math.Abs(got-want) <= 1e-6) {
		t.Errorf("%s = %.15f, want %.15f (diff=%g)", label, got, want, math.Abs(got-want))
	}
}

func TestLukaszykKarmowskiParityWithPythonService(t *testing.T) {
	fix := loadParityGoldenFixture(t)
	for _, tc := range fix.LukaszykKarmowskiCases {
		got := LukaszykKarmowskiDiff(tc.D, tc.Delta)
		assertClose(t, "LukaszykKarmowskiDiff", got, tc.Want)
	}
}

func TestMarginalSurprisalContParityWithPythonService(t *testing.T) {
	fix := loadParityGoldenFixture(t)
	for _, tc := range fix.MarginalSurprisalContCases {
		got := MarginalSurprisalCont(tc.X1, tc.X2, tc.Delta)
		assertClose(t, "MarginalSurprisalCont", got, tc.Want)
	}
}

func TestJointCaseSurprisalAndKNNParityWithPythonService(t *testing.T) {
	fix := loadParityGoldenFixture(t)
	jp := fix.JointCaseParity
	rawCases := make([]map[string]float64, len(jp.Baseline))
	baseline := make([]CaseVector, len(jp.Baseline))
	for i, rec := range jp.Baseline {
		rawCases[i], baseline[i] = splitCaseRecord(t, rec, jp.ContKeys, jp.NomKeys)
	}

	devs := ComputeDeviations(rawCases, jp.ContKeys)
	for k, want := range jp.ExpectedDeviations {
		assertClose(t, "deviation["+k+"]", devs[k], want)
	}

	_, queryNormal := splitCaseRecord(t, jp.QueryNormal, jp.ContKeys, jp.NomKeys)
	_, queryAnomalous := splitCaseRecord(t, jp.QueryAnomalous, jp.ContKeys, jp.NomKeys)

	normalScores := make([]float64, len(baseline))
	anomScores := make([]float64, len(baseline))
	for i, b := range baseline {
		sNorm, _ := CaseSurprisal(queryNormal, b, devs, jp.ContKeys, jp.NomKeys)
		normalScores[i] = sNorm
		assertClose(t, "normal pairwise", sNorm, jp.ExpectedNormalPairwise[i])

		sAnom, _ := CaseSurprisal(queryAnomalous, b, devs, jp.ContKeys, jp.NomKeys)
		anomScores[i] = sAnom
		assertClose(t, "anomalous pairwise", sAnom, jp.ExpectedAnomalousPairwise[i])
	}

	assertClose(t, "normal kNN-3", KNNMean(normalScores, 3), jp.ExpectedNormalKNN3)
	assertClose(t, "anomalous kNN-3", KNNMean(anomScores, 3), jp.ExpectedAnomalousKNN3)
}

func TestSecurityLogCharacterFeaturesAndHTTPContractParityWithPythonService(t *testing.T) {
	fix := loadParityGoldenFixture(t)
	for _, tc := range fix.SecurityLogCharacterFeatures {
		assertClose(t, "len("+tc.Sample+")", float64(len(tc.Sample)), tc.Len)
		assertClose(t, "shannon_entropy("+tc.Sample+")", template.ShannonEntropy(tc.Sample), tc.ShannonEntropy)

		symRatio, digRatio, upRatio := computeCharClassRatios(tc.Sample)
		assertClose(t, "symbol_ratio_x10("+tc.Sample+")", symRatio*10.0, tc.SymbolRatioX10)
		assertClose(t, "digit_ratio_x10("+tc.Sample+")", digRatio*10.0, tc.DigitRatioX10)
		assertClose(t, "upper_ratio_x10("+tc.Sample+")", upRatio*10.0, tc.UpperRatioX10)

		feat := ExtractFeatures(model.TemplateWindow{
			Service:    "api",
			Level:      "INFO",
			Template:   "GET /healthz HTTP/1.1 200 2ms",
			SampleLine: tc.Sample,
			Count:      5,
		})
		assertClose(t, "ExtractFeatures.symbol_ratio_x10", feat.Continuous[3], tc.SymbolRatioX10)
		assertClose(t, "ExtractFeatures.digit_ratio_x10", feat.Continuous[6], tc.DigitRatioX10)
		assertClose(t, "ExtractFeatures.upper_ratio_x10", feat.Continuous[7], tc.UpperRatioX10)
	}

	// Verify HTTPClient.VerifyWindow emits prompt tokens parseable by surprisal-service
	// and consumes the exact response contract fields from the golden fixture.
	win := model.TemplateWindow{
		Service:    "api",
		Level:      "INFO",
		Template:   "t-ok",
		SampleLine: fix.SecurityLogCharacterFeatures[0].Sample,
		Count:      5,
	}
	ref := ExtractFeatures(win)
	var captured verifyRequestPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/verify/completion" {
			http.Error(w, "bad path", http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"is_conforming":true,"measured_surprisal_nats":0.0,"predicted_tag":"INFO","candidate_tag":"INFO","influential_cases":[],"explanation":"exact baseline match"}`))
	}))
	defer srv.Close()

	client, err := NewHTTPClient(srv.URL, time.Second, false)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	vResp, err := client.VerifyWindow(context.Background(), win, []LogFeatures{ref}, 5.0)
	if err != nil {
		t.Fatalf("VerifyWindow: %v", err)
	}
	for _, token := range []string{"svc=", "lvl=", "tok=", "len=", "ent=", "sym=", "cnt="} {
		if !strings.Contains(captured.Prompt, token) {
			t.Fatalf("captured VerifyWindow prompt missing parity key %q: %q", token, captured.Prompt)
		}
	}
	if !vResp.IsConforming || vResp.MeasuredSurprisalNats != 0.0 || vResp.Explanation == "" {
		t.Fatalf("unexpected VerifyWindow response decoding: %+v", vResp)
	}
}

func TestMathSanitizesNonFiniteAndZeroDelta(t *testing.T) {
	if got := LukaszykKarmowskiDiff(math.NaN(), 0); math.IsNaN(got) || math.IsInf(got, 0) || got <= 0 {
		t.Fatalf("unexpected LukaszykKarmowskiDiff(NaN, 0) = %v", got)
	}
	if got := MarginalSurprisalCont(math.Inf(1), 1.0, 0); got != 0 {
		t.Fatalf("expected 0 for Inf input, got %v", got)
	}
	if got := MarginalSurprisalCont(1.0, 1.0, -5.0); got != 0 {
		t.Fatalf("expected 0 for identical inputs with negative delta, got %v", got)
	}
	if got := MarginalSurprisalNom("INFO", "INFO"); got != 0 {
		t.Fatalf("expected 0 for equal nominal values, got %v", got)
	}
	if got := MarginalSurprisalNom("INFO", "ERROR"); got != NominalMismatchNats {
		t.Fatalf("expected %v for mismatched nominal values, got %v", NominalMismatchNats, got)
	}
}

func TestOverflowSafeMathOnExtremeFiniteRanges(t *testing.T) {
	// [-1e308, 1e308]: mean=0, MAD=1e308 (must not overflow to MinDeviationFloor).
	devs := ComputeDeviations([]map[string]float64{{"x": -1e308}, {"x": 1e308}}, []string{"x"})
	if math.IsNaN(devs["x"]) || math.IsInf(devs["x"], 0) || math.Abs(devs["x"]-1e308)/1e308 > 1e-12 {
		t.Fatalf("ComputeDeviations([-1e308, 1e308]) = %v, want 1e308", devs["x"])
	}

	// Normalized distance u = |1e308 - (-1e308)| / 1e308 = 2 -> 2 + 0.5*exp(-2)*5 - 1.5 ≈ 0.838338208.
	got := MarginalSurprisalCont(1e308, -1e308, 1e308)
	want := 2.0 + 0.5*math.Exp(-2.0)*5.0 - 1.5
	assertClose(t, "MarginalSurprisalCont(1e308, -1e308, 1e308)", got, want)

	// Closely spaced large finite floats (3*2^52 and 3*2^52 - 2, delta=0.25 -> exact u=8)
	// must subtract before dividing so precision is not lost to premature scaling.
	bigX1 := float64(3 * (1 << 52))
	bigX2 := bigX1 - 2.0
	wantBig := 8.0 + 0.5*math.Exp(-8.0)*11.0 - 1.5
	assertClose(t, "MarginalSurprisalCont(3*2^52, 3*2^52-2, 0.25)", MarginalSurprisalCont(bigX1, bigX2, 0.25), wantBig)

	// KNNMean of two 1e308 neighbors, mixed-sign [-1e308, 1e308], AND cancellation [-1e308, 1, 1e308]
	// must all remain exact and finite.
	km := KNNMean([]float64{1e308, 1e308}, 2)
	if math.IsNaN(km) || math.IsInf(km, 0) || math.Abs(km-1e308)/1e308 > 1e-12 {
		t.Fatalf("KNNMean([1e308, 1e308], 2) = %v, want 1e308", km)
	}
	kmMixed := KNNMean([]float64{-1e308, 1e308}, 2)
	if math.IsNaN(kmMixed) || math.IsInf(kmMixed, 0) || math.Abs(kmMixed) > 1e-12 {
		t.Fatalf("KNNMean([-1e308, 1e308], 2) = %v, want 0", kmMixed)
	}
	kmCancel := KNNMean([]float64{-1e308, 1.0, 1e308}, 3)
	if math.IsNaN(kmCancel) || math.IsInf(kmCancel, 0) || math.Abs(kmCancel-(1.0/3.0)) > 1e-12 {
		t.Fatalf("KNNMean([-1e308, 1, 1e308], 3) = %.15f, want 1/3", kmCancel)
	}

	// LukaszykKarmowskiDiff(5e307, 5e307) must not overflow intermediate 3*delta+d.
	elkHuge := LukaszykKarmowskiDiff(5e307, 5e307)
	wantELK := (1.0 + 0.5*math.Exp(-1.0)*4.0) * 5e307
	if math.IsNaN(elkHuge) || math.IsInf(elkHuge, 0) || math.Abs(elkHuge-wantELK)/wantELK > 1e-12 {
		t.Fatalf("LukaszykKarmowskiDiff(5e307, 5e307) = %v, want %v", elkHuge, wantELK)
	}
	// LukaszykKarmowskiDiff(0, math.MaxFloat64) = 1.5*MaxFloat64 overflows float64 and must saturate at MaxFloat64.
	if elkSat := LukaszykKarmowskiDiff(0, math.MaxFloat64); elkSat != math.MaxFloat64 {
		t.Fatalf("LukaszykKarmowskiDiff(0, MaxFloat64) = %v, want MaxFloat64", elkSat)
	}

	// Joint pairSurprisal across two large finite continuous marginals (~1.2e308 each) must
	// exercise saturatingAdd and saturate cleanly at MaxFloat64 (never +Inf).
	var a, b LogFeatures
	a.Continuous[0], a.Continuous[1] = 3e307, 3e307
	var d [ContinuousFeatureCount]float64
	for i := range d {
		d[i] = MinDeviationFloor
	}
	joint, _ := pairSurprisal(a, b, d)
	if joint != math.MaxFloat64 {
		t.Fatalf("expected pairSurprisal saturatingAdd to clamp at MaxFloat64, got %v", joint)
	}
}
