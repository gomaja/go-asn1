// Code generated from eSIM runtime source. DO NOT EDIT.

// Runtime source: runtime/ber/constraints.go; SHA-256 ecdf458b6e94f7e16b7e7878fb81375fd694acc26d5646c002a73692a039d9ff.
package ber

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"unsafe"
	"weak"

	"github.com/gomaja/go-asn1/telecom/esim/runtime/tag"
)

// MaxObservedValueBytes is the largest retained observation. Reports copy only
// this prefix, and ObservedValueLength records the full pre-cap length in bytes.
const MaxObservedValueBytes = 64

// RuleRef identifies the published rule independently of diagnostic wording.
type RuleRef struct {
	Document string
	Edition  string
	Clause   string
	Erratum  string
}

// ViolationKind distinguishes source constraints from protocol text rules.
type ViolationKind uint8

const (
	ASN1Constraint ViolationKind = iota
	ProtocolRule
)

func identifyViolation(v Violation) Violation {
	if v.Rule.Document != "" {
		return v
	}
	if v.ObservedLength != nil {
		v.Rule = RuleRef{Document: "ITU-T X.680", Edition: "02/2021", Clause: "51.5"}
		return v
	}
	v.Rule = RuleRef{Document: "ITU-T X.680", Edition: "02/2021", Clause: "51"}
	return v
}

// Violation describes an encoded or decoded abstract value outside its ASN.1
// permitted set. ITU-T X.680 (02/2021) §§49.7, 50.1, 51.2.2, 51.4.2, 51.5.3.
type Violation struct {
	Kind                ViolationKind
	Rule                RuleRef
	Path                string
	Constraint          string
	ObservedLength      *int
	ObservedValue       string
	ObservedValueLength int // bytes in the full observation before the 64-byte cap
	// OctetOffset is the zero-based offset in the concatenated string contents
	// for a wire-text violation; nil means the check has no octet location.
	OctetOffset  *int
	scope        *reportScope
	source       weak.Pointer[byte]
	preflight    bool
	observedHash [32]byte
}

// ValidationError is returned by a strict BER codec for a value outside its
// permitted set. A caller can inspect it with errors.As.
type ValidationError struct{ Violation }

// Unwrap returns ErrInvalidValue for error-chain matching.
func (e *ValidationError) Unwrap() error { return ErrInvalidValue }

func (e *ValidationError) Error() string {
	if e.ObservedLength != nil {
		return fmt.Sprintf("%s length %d violates %s", e.Path, *e.ObservedLength, e.Constraint)
	}
	return fmt.Sprintf("%s value %s violates %s", e.Path, e.ObservedValue, e.Constraint)
}

// EncodeOption configures a generated BER encoder.
type EncodeOption interface{ applyEncode(*encodeConfig) error }

type encodeConfig struct {
	tolerant              bool
	noReplay              bool
	violations            *ViolationLog
	reportScope           *reportScope
	reportJournal         *stageJournal
	hasPath               bool
	collectionSizeChecked bool
}

// ToleranceOption is the single opt-in policy shared by generated BER
// decoders and encoders.
type ToleranceOption interface {
	DecodeOption
	EncodeOption
}

type toleranceOption struct {
	violations *ViolationLog
	scope      *reportScope
	journal    *stageJournal
}

// ViolationLog collects constraint violations from concurrent BER codecs.
// Repeated reports of the same violation in a staged codec call are idempotent.
// Snapshot returns an independent copy in first-report order. A zero value is
// ready for use; separate staged codec calls retain separate histories.
type ViolationLog struct {
	mu      sync.Mutex
	records []Violation
	scope   *reportScope
	seen    map[violationKey]int
	wire    map[wireViolationKey]int
}

// A ledger is private to one operation and shared by nested stages. It counts
// unique reports before publication, so preflight/typed reconciliation costs
// one budget unit even when those passes write into different pending logs.
type reportScope struct {
	mu            sync.Mutex
	nextID        uint64
	ledger        ViolationLog
	recordIDs     []uint64
	recordRefs    []int
	recordBytes   []int
	observedBytes int
}

type ledgerUndoEntry struct {
	id         uint64
	wasReplace bool
	prev       *Violation
}

type deferredUndoEntry struct {
	entry       *deferredAlphabetEntry
	wasClaim    bool
	prevClaimed bool
	prevPath    string
}

type stageJournal struct {
	parent   *stageJournal
	entries  []ledgerUndoEntry
	deferred []deferredUndoEntry
}

func (scope *reportScope) reserve(record Violation, limits DiagnosticLimits, journal *stageJournal) error {
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if index, exists := scope.ledger.findLocked(record); exists {
		prev := scope.ledger.records[index]
		replaced := scope.ledger.replaceLocked(index, record)
		if journal != nil && index < len(scope.recordIDs) {
			scope.recordRefs[index]++
			if replaced {
				prevCopy := prev
				journal.entries = append(journal.entries, ledgerUndoEntry{
					id:         scope.recordIDs[index],
					wasReplace: true,
					prev:       &prevCopy,
				})
			} else {
				journal.entries = append(journal.entries, ledgerUndoEntry{
					id:         scope.recordIDs[index],
					wasReplace: false,
				})
			}
		}
		return nil
	}
	if limits.MaxRecords != 0 && len(scope.ledger.records) >= limits.MaxRecords {
		return fmt.Errorf("%w: BER diagnostic record limit exceeded", ErrResourceLimit)
	}
	size := len(record.ObservedValue)
	// Subtraction precedes addition, keeping the byte counter within its limit.
	if limits.MaxObservedBytes != 0 && size > limits.MaxObservedBytes-scope.observedBytes {
		return fmt.Errorf("%w: BER diagnostic observed-byte limit exceeded", ErrResourceLimit)
	}
	scope.nextID++
	id := scope.nextID
	scope.ledger.appendLocked(record)
	scope.recordIDs = append(scope.recordIDs, id)
	scope.recordRefs = append(scope.recordRefs, 1)
	addedBytes := 0
	if limits.MaxObservedBytes != 0 {
		scope.observedBytes += size
		addedBytes = size
	}
	scope.recordBytes = append(scope.recordBytes, addedBytes)
	if journal != nil {
		journal.entries = append(journal.entries, ledgerUndoEntry{
			id:         id,
			wasReplace: false,
		})
	}
	return nil
}

func (scope *reportScope) commitJournal(journal *stageJournal) {
	if scope == nil || journal == nil {
		return
	}
	scope.mu.Lock()
	if journal.parent != nil {
		if len(journal.entries) != 0 {
			journal.parent.entries = append(journal.parent.entries, journal.entries...)
		}
		if len(journal.deferred) != 0 {
			journal.parent.deferred = append(journal.parent.deferred, journal.deferred...)
		}
	}
	journal.entries = nil
	journal.deferred = nil
	scope.mu.Unlock()
}

func (scope *reportScope) rollbackJournal(journal *stageJournal) {
	if scope == nil || journal == nil {
		return
	}
	scope.mu.Lock()
	defer scope.mu.Unlock()
	for i := len(journal.deferred) - 1; i >= 0; i-- {
		undo := journal.deferred[i]
		if undo.entry == nil {
			continue
		}
		if undo.wasClaim {
			undo.entry.claimed = undo.prevClaimed
		} else {
			undo.entry.path = undo.prevPath
		}
	}
	journal.deferred = nil
	if len(journal.entries) == 0 {
		return
	}
	for i := len(journal.entries) - 1; i >= 0; i-- {
		entry := journal.entries[i]
		index := -1
		for pos := len(scope.recordIDs) - 1; pos >= 0; pos-- {
			if scope.recordIDs[pos] == entry.id {
				index = pos
				break
			}
		}
		if index < 0 || index >= len(scope.ledger.records) {
			continue
		}
		if entry.wasReplace {
			if entry.prev != nil {
				scope.ledger.records[index] = *entry.prev
			}
			if scope.recordRefs[index] > 1 {
				scope.recordRefs[index]--
			}
			continue
		}
		if scope.recordRefs[index] > 1 {
			scope.recordRefs[index]--
			continue
		}
		if scope.recordBytes[index] <= scope.observedBytes {
			scope.observedBytes -= scope.recordBytes[index]
		} else {
			scope.observedBytes = 0
		}
		scope.ledger.records = append(scope.ledger.records[:index], scope.ledger.records[index+1:]...)
		scope.recordIDs = append(scope.recordIDs[:index], scope.recordIDs[index+1:]...)
		scope.recordRefs = append(scope.recordRefs[:index], scope.recordRefs[index+1:]...)
		scope.recordBytes = append(scope.recordBytes[:index], scope.recordBytes[index+1:]...)
	}
	journal.entries = nil
	scope.ledger.rebuildIndexesLocked()
}

type violationKey struct {
	scope            *reportScope
	path, constraint string
	source           weak.Pointer[byte]
	offset           int
	observed         [32]byte
	length           int
	hasLength        bool
}

type wireViolationKey struct {
	scope      *reportScope
	constraint string
	source     weak.Pointer[byte]
	offset     int
}

func reportKey(record Violation) violationKey {
	key := violationKey{scope: record.scope, path: record.Path, constraint: record.Constraint, source: record.source, offset: -1}
	if record.OctetOffset != nil {
		key.offset = *record.OctetOffset
	} else {
		// Abstract-value checks have no received octet. Keep distinct observed
		// values and lengths rather than treating an unknown location as zero.
		key.observed = record.observedHash
		if record.ObservedLength != nil {
			key.length, key.hasLength = *record.ObservedLength, true
		}
	}
	return key
}

func (log *ViolationLog) appendWithJournal(record Violation, limits DiagnosticLimits, journal *stageJournal) error {
	// Hash before copying the bounded observation. Distinct long abstract values
	// that share a prefix still have distinct keys without retaining their tails.
	record.observedHash = sha256.Sum256([]byte(record.ObservedValue))
	record.ObservedValueLength = len(record.ObservedValue)
	record.ObservedValue = strings.Clone(record.ObservedValue[:min(len(record.ObservedValue), MaxObservedValueBytes)])
	if record.scope != nil {
		if err := record.scope.reserve(record, limits, journal); err != nil {
			return err
		}
	}
	log.mu.Lock()
	if record.scope == nil {
		record.scope = log.scope
	}
	if log.scope == nil {
		log.records = append(log.records, publishedViolation(record))
	} else {
		log.appendLocked(record)
	}
	log.mu.Unlock()
	return nil
}

func (log *ViolationLog) appendBatch(records []Violation) {
	log.mu.Lock()
	for _, record := range records {
		if log.scope == nil {
			log.records = append(log.records, publishedViolation(record))
		} else {
			log.appendLocked(record)
		}
	}
	log.mu.Unlock()
}

// Public histories and strict ValidationErrors carry no operation ledger or
// input identity, always record pre-cap ObservedValueLength, and clone/cap
// ObservedValue to MaxObservedValueBytes so large caller buffers are never pinned.
func publishedViolation(record Violation) Violation {
	record = identifyViolation(record)
	if record.ObservedValueLength == 0 {
		record.ObservedValueLength = len(record.ObservedValue)
	}
	record.ObservedValue = strings.Clone(record.ObservedValue[:min(len(record.ObservedValue), MaxObservedValueBytes)])
	record.scope = nil
	record.source = weak.Pointer[byte]{}
	record.observedHash = [32]byte{}
	record.preflight = false
	return record
}

func (log *ViolationLog) findLocked(record Violation) (int, bool) {
	if index, exists := log.seen[reportKey(record)]; exists {
		return index, true
	}
	if record.source != (weak.Pointer[byte]{}) && record.OctetOffset != nil {
		wireKey := wireViolationKey{record.scope, record.Constraint, record.source, *record.OctetOffset}
		if index, exists := log.wire[wireKey]; exists && (record.preflight || log.records[index].preflight) {
			return index, true
		}
	}
	return 0, false
}

func (log *ViolationLog) replaceLocked(index int, record Violation) bool {
	if !log.records[index].preflight {
		return false
	}
	if !record.preflight || pathDepth(record.Path) > pathDepth(log.records[index].Path) {
		// Schema-free preflight knows only the enclosing path. Upgrade it with
		// a deeper enclosing path or with the typed/opaque field path for the
		// same received string and octet. Never reconcile two different typed
		// paths through a provisional preflight key.
		delete(log.seen, reportKey(log.records[index]))
		log.records[index] = record
		log.seen[reportKey(record)] = index
		return true
	}
	return false
}

func (log *ViolationLog) rebuildIndexesLocked() {
	log.seen = make(map[violationKey]int, len(log.records))
	log.wire = nil
	for index, record := range log.records {
		log.seen[reportKey(record)] = index
		if record.source != (weak.Pointer[byte]{}) && record.OctetOffset != nil {
			if log.wire == nil {
				log.wire = make(map[wireViolationKey]int)
			}
			wireKey := wireViolationKey{record.scope, record.Constraint, record.source, *record.OctetOffset}
			log.wire[wireKey] = index
		}
	}
}

func (log *ViolationLog) appendLocked(record Violation) {
	if index, exists := log.findLocked(record); exists {
		log.replaceLocked(index, record)
		return
	}
	if log.seen == nil {
		log.seen = make(map[violationKey]int)
	}
	if record.source != (weak.Pointer[byte]{}) && record.OctetOffset != nil {
		wireKey := wireViolationKey{record.scope, record.Constraint, record.source, *record.OctetOffset}
		if log.wire == nil {
			log.wire = make(map[wireViolationKey]int)
		}
		log.wire[wireKey] = len(log.records)
	}
	log.seen[reportKey(record)] = len(log.records)
	log.records = append(log.records, record)
}

// Snapshot returns the reports collected so far without exposing the log's storage.
func (log *ViolationLog) Snapshot() []Violation {
	log.mu.Lock()
	defer log.mu.Unlock()
	snapshot := make([]Violation, len(log.records))
	copy(snapshot, log.records)
	for i := range snapshot {
		if snapshot[i].ObservedLength != nil {
			length := *snapshot[i].ObservedLength
			snapshot[i].ObservedLength = &length
		}
		if snapshot[i].OctetOffset != nil {
			offset := *snapshot[i].OctetOffset
			snapshot[i].OctetOffset = &offset
		}
	}
	return snapshot
}

// Reset discards all reports collected so far.
func (log *ViolationLog) Reset() {
	log.mu.Lock()
	log.records = nil
	log.seen = nil
	log.wire = nil
	log.mu.Unlock()
}

// WithTolerance admits out-of-constraint BER values. A generated
// decode or encode call publishes its violations to reports only when that
// call succeeds. Failed calls publish nothing. The log may be shared across
// concurrent codecs.
// Each direct runtime call starts a fresh report scope, even when it reuses
// this option. Generated codecs use staging to share one scope across the
// preflight and typed passes and all nested calls in one outer operation.
// Received BER bytes are kept only when a valid noncanonical form or a
// tolerated constraint violation would otherwise change on re-encoding, and
// only while the typed contents remain unchanged. Modified values encode from
// their current fields; DER always encodes from the typed value. The report
// destination must be non-nil. Tolerance covers only values
// representable in the generated int64 or uint64 field. An unrepresentable
// INTEGER returns ErrInvalidValue and records no violation (ITU-T X.680
// (02/2021) §§49.7, 50–51).
func WithTolerance(reports *ViolationLog) ToleranceOption {
	return &toleranceOption{violations: reports}
}

func noReportCommit(bool) {}

// GeneratedBERDecodeStage manages the report-staging and root-completion
// lifecycle of one generated BER UnmarshalBER call. Its Finish method must be
// deferred on entry and called once before returning.
type GeneratedBERDecodeStage struct {
	commit func(bool)
	form   *berFormState
	isRoot bool
}

// Finish commits or rolls back staged reports and releases root decode scratch
// resources on both successful and failed root exits.
func (s GeneratedBERDecodeStage) Finish(success bool) {
	if s.commit != nil {
		s.commit(success)
	}
	if !s.isRoot || s.form == nil {
		return
	}
	s.form.flags &^= formFlagGeneratedStageActive
	s.form.setFlag(formFlagCompleted)
	if s.form.hasFlag(formFlagPooledProof) {
		s.form.flags &^= formFlagPooledProof
		if s.form.hasFlag(formFlagPooledOwned) {
			s.form.flags &^= formFlagPooledOwned | formFlagProofOwnsRoot
			s.form.rootData = nil
			s.form.rootLen = 0
		}
		if p := s.form.proof; p != nil {
			bp := p.pooled
			s.form.proof = nil
			var provCount uint8
			if bp != nil && s.form.inlineProv == &bp.inlineProv[0] {
				provCount = s.form.inlineProvCount
				s.form.inlineProv = nil
				s.form.inlineProvCount = 0
				s.form.inlineProvCap = 0
			}
			if bp != nil {
				bp.reset(provCount)
				berProofPool.Put(bp)
			}
		}
	}
}

// StageGeneratedBERDecode prepares report staging and form tracking for a
// generated BER decoder entry point, returning an independent option slice for
// caller-supplied root options and zero-allocation staging for nested child
// contexts without tolerance.
func StageGeneratedBERDecode(options []DecodeOption) ([]DecodeOption, GeneratedBERDecodeStage) {
	if len(options) == 0 {
		storage := new(trackedFormStorage)
		storage.state.flags = formFlagPooledProof | formFlagGeneratedStageActive
		storage.formOption[0] = berFormOption{state: &storage.state}
		return storage.formOption[:], GeneratedBERDecodeStage{form: &storage.state, isRoot: true}
	}
	if len(options) == 1 {
		switch opt := options[0].(type) {
		case generatedModeOption:
			storage := new(trackedFormStorage)
			flags := formFlagPooledProof | formFlagGeneratedStageActive
			switch opt.mode {
			case generatedModeLight:
				flags |= formFlagForceLight
			case generatedModeProof:
				flags |= formFlagForceProof
			}
			storage.state.flags = flags
			storage.formOption[0] = berFormOption{state: &storage.state}
			return storage.formOption[:], GeneratedBERDecodeStage{form: &storage.state, isRoot: true}
		case *generatedDecodeOption:
			if opt != nil && (opt.config == nil || !opt.config.tolerant || opt.config.violations == nil || opt.config.reportScope == nil) {
				if opt.isChild {
					return options, GeneratedBERDecodeStage{}
				}
				form := opt.formState()
				wasActive := form != nil && (form.hasFlag(formFlagGeneratedStageActive) || form.hasFlag(formFlagGeneratedPreflight)) && !form.hasFlag(formFlagCompleted)
				isRoot := form != nil && !wasActive && !form.hasFlag(formFlagCompleted)
				if isRoot {
					form.flags &^= formFlagPreflightValidated | formFlagPreflightTolerant
					form.setFlag(formFlagGeneratedStageActive)
				}
				return []DecodeOption{opt}, GeneratedBERDecodeStage{form: form, isRoot: isRoot}
			}
		case berFormOption:
			if opt.state != nil {
				wasActive := (opt.state.hasFlag(formFlagGeneratedStageActive) || opt.state.hasFlag(formFlagGeneratedPreflight)) && !opt.state.hasFlag(formFlagCompleted)
				if opt.state.hasFlag(formFlagCompleted) {
					forced := opt.state.flags & formFlagsForcedModeMask
					*opt.state = berFormState{flags: forced}
				}
				isRoot := !wasActive
				if isRoot {
					opt.state.flags &^= formFlagPreflightValidated | formFlagPreflightTolerant
					opt.state.setFlag(formFlagGeneratedStageActive)
				}
				return []DecodeOption{opt}, GeneratedBERDecodeStage{form: opt.state, isRoot: isRoot}
			}
		}
	}
	existingForm := decodeFormState(options)
	wasActive := existingForm != nil && (existingForm.hasFlag(formFlagGeneratedStageActive) || existingForm.hasFlag(formFlagGeneratedPreflight)) && !existingForm.hasFlag(formFlagCompleted)
	if existingForm != nil && existingForm.hasFlag(formFlagCompleted) && !hasGeneratedDecodeContextOption(options) {
		forced := existingForm.flags & formFlagsForcedModeMask
		*existingForm = berFormState{flags: forced}
	}
	staged, commit := StageDecodeReports(options)
	tracked := TrackBERForm(staged)
	form := decodeFormState(tracked)
	if existingForm == nil && form != nil {
		form.setFlag(formFlagPooledProof)
	}
	isRoot := !wasActive && form != nil && !form.hasFlag(formFlagCompleted)
	if isRoot {
		form.flags &^= formFlagPreflightValidated | formFlagPreflightTolerant
		form.setFlag(formFlagGeneratedStageActive)
	}
	return tracked, GeneratedBERDecodeStage{commit: commit, form: form, isRoot: isRoot}
}

func hasGeneratedDecodeContextOption(options []DecodeOption) bool {
	for _, option := range options {
		switch value := option.(type) {
		case *generatedDecodeOption:
			if value != nil {
				return true
			}
		case diagnosticChildOption:
			if hasGeneratedDecodeContextOption(value.options) {
				return true
			}
		}
	}
	return false
}

func cloneDecodeOptionSlice(options []DecodeOption) []DecodeOption {
	if len(options) == 0 {
		return nil
	}
	cloned := append([]DecodeOption(nil), options...)
	for i, option := range cloned {
		if diagnostic, ok := option.(diagnosticChildOption); ok {
			diagnostic.options = cloneDecodeOptionSlice(diagnostic.options)
			cloned[i] = diagnostic
		}
	}
	return cloned
}

// StageDecodeReports gives a generated decoder a private report destination.
// Its finish function publishes the staged reports only on success. Nested
// generated calls commit into the parent's private destination.
func StageDecodeReports(options []DecodeOption) ([]DecodeOption, func(bool)) {
	if len(options) == 1 {
		if context, ok := options[0].(*generatedDecodeOption); ok && context != nil {
			if context.config == nil || !context.config.tolerant || context.config.violations == nil || context.config.reportScope == nil {
				return []DecodeOption{context}, noReportCommit
			}
			destination := context.config.violations
			scope := context.config.reportScope
			journal := &stageJournal{parent: context.config.reportJournal}
			pending := ViolationLog{scope: scope}
			stagedCfg := *context.config
			stagedCfg.violations = &pending
			stagedCfg.reportJournal = journal
			staged := *context
			staged.config = &stagedCfg
			var once sync.Once
			return []DecodeOption{&staged}, func(success bool) {
				once.Do(func() {
					if success {
						scope.commitJournal(journal)
						destination.appendBatch(pending.Snapshot())
					} else {
						scope.rollbackJournal(journal)
					}
				})
			}
		}
	}
	if !decodeToleranceNeedsStaging(options) {
		// Nothing to stage, but the caller still gets an independent copy, as
		// the staged path below returns: later edits to options (or nested
		// diagnostic option slices) must not change this call.
		return cloneDecodeOptionSlice(options), noReportCommit
	}
	var commits []func(bool)
	staged := stageDecodeOptionSlice(options, &commits)
	var once sync.Once
	return staged, func(success bool) {
		once.Do(func() {
			for _, commit := range commits {
				commit(success)
			}
		})
	}
}

func stageDecodeOptionSlice(options []DecodeOption, commits *[]func(bool)) []DecodeOption {
	staged := append([]DecodeOption(nil), options...)
	for i, option := range staged {
		if context, ok := option.(*generatedDecodeOption); ok && context != nil {
			if context.config == nil || !context.config.tolerant || context.config.violations == nil || context.config.reportScope == nil {
				continue
			}
			destination := context.config.violations
			scope := context.config.reportScope
			journal := &stageJournal{parent: context.config.reportJournal}
			pending := ViolationLog{scope: scope}
			copiedCfg := *context.config
			copiedCfg.violations = &pending
			copiedCfg.reportJournal = journal
			copied := *context
			copied.config = &copiedCfg
			staged[i] = &copied
			*commits = append(*commits, func(success bool) {
				if success {
					scope.commitJournal(journal)
					destination.appendBatch(pending.Snapshot())
				} else {
					scope.rollbackJournal(journal)
				}
			})
			continue
		}
		if diagnostic, ok := option.(diagnosticChildOption); ok {
			if decodeToleranceNeedsStaging(diagnostic.options) {
				diagnostic.options = stageDecodeOptionSlice(diagnostic.options, commits)
			} else {
				diagnostic.options = cloneDecodeOptionSlice(diagnostic.options)
			}
			staged[i] = diagnostic
			continue
		}
		tolerance, ok := option.(*toleranceOption)
		if !ok || tolerance == nil || tolerance.violations == nil {
			continue
		}
		destination := tolerance.violations
		scope := destination.scope
		var journal *stageJournal
		if scope == nil {
			scope = new(reportScope)
		} else {
			// Only nested stages share an enclosing ledger that survives
			// child failure; a failed root stage discards its entire scope.
			journal = &stageJournal{parent: tolerance.journal}
		}
		pending := ViolationLog{scope: scope}
		staged[i] = &toleranceOption{violations: &pending, scope: scope, journal: journal}
		*commits = append(*commits, func(success bool) {
			if success {
				scope.commitJournal(journal)
				destination.appendBatch(pending.Snapshot())
			} else {
				scope.rollbackJournal(journal)
			}
		})
	}
	return staged
}

func decodeToleranceNeedsStaging(options []DecodeOption) bool {
	for _, option := range options {
		if context, ok := option.(*generatedDecodeOption); ok && context != nil && context.config != nil && context.config.tolerant && context.config.violations != nil && context.config.reportScope != nil {
			return true
		}
		if tolerance, ok := option.(*toleranceOption); ok && tolerance != nil && tolerance.violations != nil {
			return true
		}
		if child, ok := option.(diagnosticChildOption); ok && decodeToleranceNeedsStaging(child.options) {
			return true
		}
	}
	return false
}

// StageEncodeReports is the encoder counterpart of StageDecodeReports.
func StageEncodeReports(options []EncodeOption) ([]EncodeOption, func(bool)) {
	needsStaging := false
	replay := false
	for _, option := range options {
		if _, ok := option.(replayModeOption); ok {
			replay = true
		}
		if tolerance, ok := option.(*toleranceOption); ok && tolerance != nil && tolerance.violations != nil {
			needsStaging = true
			break
		}
	}
	if !needsStaging {
		if replay {
			// The runtime owns this option chain during one replay pass. Child
			// encoders extend it with capacity-limited appends, so no copy is
			// needed for each generated component.
			return options, noReportCommit
		}
		// An independent copy, as for StageDecodeReports.
		return append([]EncodeOption(nil), options...), noReportCommit
	}
	staged := append([]EncodeOption(nil), options...)
	var commits []func(bool)
	for i, option := range staged {
		tolerance, ok := option.(*toleranceOption)
		if !ok || tolerance == nil || tolerance.violations == nil {
			continue
		}
		destination := tolerance.violations
		scope := destination.scope
		var journal *stageJournal
		if scope == nil {
			scope = new(reportScope)
		} else {
			// Only nested stages share an enclosing ledger that survives
			// child failure; a failed root stage discards its entire scope.
			journal = &stageJournal{parent: tolerance.journal}
		}
		pending := ViolationLog{scope: scope}
		staged[i] = &toleranceOption{violations: &pending, scope: scope, journal: journal}
		commits = append(commits, func(success bool) {
			if success {
				scope.commitJournal(journal)
				destination.appendBatch(pending.Snapshot())
			} else {
				scope.rollbackJournal(journal)
			}
		})
	}
	var once sync.Once
	return staged, func(success bool) {
		once.Do(func() {
			for _, commit := range commits {
				commit(success)
			}
		})
	}
}

func (option *toleranceOption) applyDecode(config *decodeConfig) error {
	if option.violations == nil {
		return fmt.Errorf("%w: nil BER constraint report destination", ErrInvalidValue)
	}
	if config.tolerant {
		return fmt.Errorf("%w: duplicate BER constraint tolerance option", ErrInvalidValue)
	}
	config.tolerant = true
	config.violations = option.violations
	config.reportScope = option.scope
	config.reportJournal = option.journal
	if config.reportScope == nil {
		config.reportScope = new(reportScope)
	}
	return nil
}

func (option *toleranceOption) applyEncode(config *encodeConfig) error {
	if option.violations == nil {
		return fmt.Errorf("%w: nil BER constraint report destination", ErrInvalidValue)
	}
	if config.tolerant {
		return fmt.Errorf("%w: duplicate BER constraint tolerance option", ErrInvalidValue)
	}
	config.tolerant = true
	config.violations = option.violations
	config.reportScope = option.scope
	config.reportJournal = option.journal
	if config.reportScope == nil {
		config.reportScope = new(reportScope)
	}
	return nil
}

func encodeOptions(options []EncodeOption) (encodeConfig, error) {
	if len(options) == 0 {
		return encodeConfig{}, nil
	}
	var config encodeConfig
	for _, option := range options {
		switch value := option.(type) {
		case constraintPathOption:
			if value == "" || strings.Contains(string(value), ".") {
				return config, fmt.Errorf("%w: invalid BER constraint path component", ErrInvalidValue)
			}
			config.collectionSizeChecked = false
			config.hasPath = true
		case withoutBERReplayOption:
			config.noReplay = true
		case replayModeOption:
			if value.state == nil {
				return config, fmt.Errorf("%w: invalid BER replay state", ErrInvalidValue)
			}
			if value.baseline || value.comparison && !value.strict || value.collector != nil && !value.strict {
				config.tolerant = true
				if value.sink != nil {
					config.violations = value.sink
				} else if value.collector != nil {
					config.violations = &value.collector.sink
				} else {
					config.violations = value.state.ensureSink()
				}
			}
		case generatedEncodeMarker:
		case *toleranceOption:
			if value == nil || value.violations == nil {
				return config, fmt.Errorf("%w: nil BER constraint report destination", ErrInvalidValue)
			}
			if config.tolerant {
				return config, fmt.Errorf("%w: duplicate BER constraint tolerance option", ErrInvalidValue)
			}
			config.tolerant = true
			config.violations = value.violations
			config.reportScope = value.scope
			config.reportJournal = value.journal
			if config.reportScope == nil {
				config.reportScope = new(reportScope)
			}
		case parentCollectionSizeOption:
			config.collectionSizeChecked = true
		default:
			return encodeOptionsWithCustom(options)
		}
	}
	return config, nil
}

func encodeOptionsWithCustom(options []EncodeOption) (encodeConfig, error) {
	var config encodeConfig
	for _, option := range options {
		if option == nil {
			return config, fmt.Errorf("%w: nil BER encode option", ErrInvalidValue)
		}
		if err := option.applyEncode(&config); err != nil {
			return config, err
		}
	}
	return config, nil
}

// ValidateEncodeOptions rejects malformed options even for unconstrained values.
func ValidateEncodeOptions(options ...EncodeOption) error {
	_, err := encodeOptions(options)
	return err
}

// CheckDecodedLength enforces a generated SIZE check or records its violation.
func CheckDecodedLength(options []DecodeOption, path, constraint string, observed int) error {
	length := observed
	return checkDecodedConstraint(options, Violation{Path: path, Constraint: constraint, ObservedLength: &length})
}

// ObserveInteger bounds diagnostic formatting work for arbitrary-width IDs.
// Small values retain decimal observations. Large values use a sign, bit count
// and magnitude digest, avoiding a superlinear decimal conversion. This is an
// operational reporting policy, separate from X.690 (02/2021) §8.3's encoding.
func ObserveInteger(value any) string {
	if integer, ok := value.(*big.Int); ok && integer != nil && integer.BitLen() > 1024 {
		digest := sha256.Sum256(integer.Bytes())
		return fmt.Sprintf("INTEGER sign=%d bits=%d sha256=%x", integer.Sign(), integer.BitLen(), digest)
	}
	return fmt.Sprint(value)
}

// CheckDecodedValue enforces a generated value-set check or records its violation.
func CheckDecodedValue(options []DecodeOption, path, constraint, observed string) error {
	return checkDecodedConstraint(options, Violation{Path: path, Constraint: constraint, ObservedValue: observed})
}

// CheckDecodedRule enforces a rule check with an explicit normative RuleRef.
func CheckDecodedRule(options []DecodeOption, rule RuleRef, path, constraint, observed string) error {
	return checkDecodedConstraint(options, Violation{Rule: rule, Path: path, Constraint: constraint, ObservedValue: observed})
}

func checkDecodedConstraint(options []DecodeOption, violation Violation) error {
	config, err := decodeOptions(options)
	if err != nil {
		return err
	}
	violation = identifyViolation(violation)
	violation.Path = qualifyConstraintPath(options, violation.Path)
	violation.scope = config.reportScope
	if !config.tolerant {
		return &ValidationError{publishedViolation(violation)}
	}
	return config.violations.appendWithJournal(violation, config.diagnostics, config.reportJournal)
}

// CheckEncodedLength enforces a generated SIZE check or records its violation.
func CheckEncodedLength(options []EncodeOption, path, constraint string, observed int) error {
	length := observed
	return checkEncodedConstraint(options, Violation{Path: path, Constraint: constraint, ObservedLength: &length})
}

// CheckEncodedValue enforces a generated value-set check or records its violation.
func CheckEncodedValue(options []EncodeOption, path, constraint, observed string) error {
	return checkEncodedConstraint(options, Violation{Path: path, Constraint: constraint, ObservedValue: observed})
}

// CheckEncodedRule enforces a rule check with an explicit normative RuleRef.
func CheckEncodedRule(options []EncodeOption, rule RuleRef, path, constraint, observed string) error {
	return checkEncodedConstraint(options, Violation{Rule: rule, Path: path, Constraint: constraint, ObservedValue: observed})
}

func checkEncodedConstraint(options []EncodeOption, violation Violation) error {
	config, err := encodeOptions(options)
	if err != nil {
		return err
	}
	violation = identifyViolation(violation)
	violation.Path = qualifyConstraintPath(options, violation.Path)
	violation.scope = config.reportScope
	if config.tolerant {
		return config.violations.appendWithJournal(violation, DiagnosticLimits{}, config.reportJournal)
	}
	return &ValidationError{publishedViolation(violation)}
}

type constraintPathOption string

// Paths are already retained as ordered option components. Resolve them only
// when a violation needs an error or report; successful decodes and encodes
// still validate every component without allocating joined prefix strings.
func qualifyConstraintPath[Option any](options []Option, leaf string) string {
	var components []string
	for _, option := range options {
		if diagnostic, ok := any(option).(diagnosticChildOption); ok {
			path := qualifyConstraintPath(diagnostic.options, "")
			if path != "" {
				components = append(components, strings.Split(path, ".")...)
			}
			if diagnostic.isElement {
				components = append(components, fmt.Sprintf("element[%d]", diagnostic.element))
			} else if diagnostic.component != "" {
				components = append(components, diagnostic.component)
			}
			continue
		}
		if context, ok := any(option).(*generatedDecodeOption); ok && context != nil {
			var reverse []string
			var rootPrefix string
			for current := context; current != nil; current = current.parent {
				if !current.isChild {
					if current.component != "" {
						rootPrefix = current.component
					}
					break
				}
				if current.isElement {
					reverse = append(reverse, fmt.Sprintf("element[%d]", current.element))
				} else if current.component != "" {
					reverse = append(reverse, current.component)
				}
			}
			if rootPrefix != "" {
				components = append(components, strings.Split(rootPrefix, ".")...)
			}
			for index := len(reverse); index > 0; index-- {
				components = append(components, reverse[index-1])
			}
			continue
		}
		if component, ok := any(option).(constraintPathOption); ok {
			components = append(components, string(component))
		}
	}
	if len(components) == 0 {
		return leaf
	}
	if leaf != "" {
		components = append(components, leaf)
	}
	return strings.Join(components, ".")
}

func (option constraintPathOption) applyDecode(config *decodeConfig) error {
	config.collectionSizeChecked = false
	if strings.Contains(string(option), ".") || option == "" {
		return fmt.Errorf("%w: invalid BER constraint path component", ErrInvalidValue)
	}
	config.hasPath = true
	return nil
}

func (option constraintPathOption) applyEncode(config *encodeConfig) error {
	config.collectionSizeChecked = false
	if strings.Contains(string(option), ".") || option == "" {
		return fmt.Errorf("%w: invalid BER constraint path component", ErrInvalidValue)
	}
	config.hasPath = true
	return nil
}

func validConstraintPathComponent(component string) bool {
	return component != "" && !strings.Contains(component, ".")
}

// ChildDecodeOptions qualifies violations reported by a nested BER decoder.
func ChildDecodeOptions(options []DecodeOption, component string) []DecodeOption {
	if len(options) == 1 {
		switch opt := options[0].(type) {
		case *generatedDecodeOption:
			if opt != nil && (opt.formState() == nil || !opt.formState().hasFlag(formFlagCompleted)) {
				storage := new(generatedDecodeContextStorage)
				child := &storage.context
				*child = generatedDecodeOption{
					source:    opt.source,
					config:    opt.config,
					form:      opt.form,
					parent:    opt,
					component: component,
					light:     opt.light,
					hasPath:   true,
					validated: opt.validated && validConstraintPathComponent(component),
					isChild:   true,
				}
				storage.options[0] = child
				return storage.options[:]
			}
		case berFormOption:
			if opt.state != nil && opt.state.hasFlag(formFlagLightActive) && !opt.state.hasFlag(formFlagCompleted) {
				storage := new(generatedDecodeContextStorage)
				child := &storage.context
				*child = generatedDecodeOption{
					form:      opt.state,
					component: component,
					light:     true,
					hasPath:   true,
					validated: validConstraintPathComponent(component),
					isChild:   true,
				}
				storage.options[0] = child
				return storage.options[:]
			}
		}
	}
	return append(options[:len(options):len(options)], constraintPathOption(component))
}

// ChildEncodeOptions qualifies violations reported by a nested BER encoder.
func ChildEncodeOptions(options []EncodeOption, component string) []EncodeOption {
	for _, option := range options {
		if mode, ok := option.(replayModeOption); ok && (mode.baseline || mode.comparison && mode.strict && !mode.diagnostic || mode.fast != nil && mode.strict && !mode.diagnostic || mode.collector != nil && mode.strict && !mode.diagnostic) {
			return options
		}
	}
	return append(options[:len(options):len(options)], constraintPathOption(component))
}

// ConstraintToleranceEnabled reports whether a validated decode option set
// requested constraint tolerance.
func ConstraintToleranceEnabled(options []DecodeOption) bool {
	config, err := decodeOptions(options)
	return err == nil && config.tolerant
}

type berFormDiagnostics struct {
	provenance        wireProvenanceTree
	preflightOffsets  intOffsetTree
	preflightSeen     map[wireViolationKey]struct{}
	preflightByOffset map[int][]wireViolationKey
	deferredOrder     []*deferredAlphabetEntry
	deferredBySource  map[*byte]*deferredAlphabetEntry
	deferredOffsets   intOffsetTree
	deferredByOffset  map[int]*deferredAlphabetEntry
}

const (
	formFlagPreserve uint16 = 1 << iota
	formFlagGeneratedPreflight
	formFlagPreflightValidated
	formFlagPreflightTolerant
	formFlagProofNeeded
	formFlagLightActive
	formFlagLightOwnsRoot
	formFlagProofOwnsRoot
	formFlagAliasedInput
	formFlagCompleted
	formFlagPooledProof
	formFlagPooledOwned
	formFlagForceLight
	formFlagForceProof
	formFlagGeneratedStageActive
)

const formFlagsForcedModeMask = formFlagForceLight | formFlagForceProof

const (
	inlineWireProvCap = 4
	pooledWireProvCap = 24
	pooledSubProofCap = 16
	pooledSubByteMax  = 63
)

type berSubProof struct {
	source  validatedBERSource
	context generatedDecodeOption
	option  [1]DecodeOption
	bytes   [128]byte
}

type berPooledProof struct {
	proof      berFormProof
	inlineProv [pooledWireProvCap]inlineWireProvenance
	ownedBytes [256]byte
	bytes      [512]byte
	subProofs  [pooledSubProofCap]berSubProof
	subUsed    int
}

func (bp *berPooledProof) allocSubProof() *berSubProof {
	if bp == nil || bp.subUsed >= len(bp.subProofs) {
		return nil
	}
	sub := &bp.subProofs[bp.subUsed]
	bp.subUsed++
	return sub
}

func (bp *berPooledProof) reset(provCount uint8) {
	p := &bp.proof
	rs := &p.rootSource
	rs.owned = nil
	rs.validated = nil
	if rs.spans != nil {
		rs.spans = nil
	}
	if rs.shortSpansPtr != nil {
		rs.shortSpansPtr = nil
	}
	if rs.replay != nil {
		rs.replay = nil
	}
	rs.prepared = false
	rs.reconstructed = false
	rs.hasDeferredAlphabet = false
	rs.hasTinySpans = false
	if p.replayOwned != nil {
		p.replayOwned = nil
	}
	if p.pending != nil {
		p.pending = nil
	}
	if p.pendingSub != nil {
		p.pendingSub = nil
	}
	p.pooled = nil
	p.inlineBytes = nil
	rc := &p.rootConfig
	rc.form = nil
	if rc.violations != nil {
		rc.violations = nil
	}
	if rc.reportScope != nil {
		rc.reportScope = nil
	}
	if rc.reportJournal != nil {
		rc.reportJournal = nil
	}
	ctx := &p.rootContext
	ctx.source = nil
	ctx.config = nil
	ctx.form = nil
	if ctx.parent != nil {
		ctx.parent = nil
	}
	if ctx.component != "" {
		ctx.component = ""
	}
	p.contextOption[0] = nil
	for i := uint8(0); i < provCount && int(i) < len(bp.inlineProv); i++ {
		bp.inlineProv[i] = inlineWireProvenance{}
	}
	for i := 0; i < bp.subUsed; i++ {
		bp.subProofs[i].source = validatedBERSource{}
		bp.subProofs[i].context = generatedDecodeOption{}
		bp.subProofs[i].option[0] = nil
	}
	bp.subUsed = 0
}

var berProofPool = sync.Pool{
	New: func() any { return new(berPooledProof) },
}

type berFormProof struct {
	rootSource    validatedBERSource
	replayOwned   []byte
	pending       *validatedBERSource
	pendingSub    *berSubProof
	pooled        *berPooledProof
	inlineBytes   *[512]byte
	rootConfig    decodeConfig
	rootContext   generatedDecodeOption
	contextOption [1]DecodeOption
}

type berFormState struct {
	rootData        *byte
	rootLen         int
	proof           *berFormProof
	diag            *berFormDiagnostics
	inlineProv      *inlineWireProvenance
	flags           uint16
	inlineProvCount uint8
	inlineProvCap   uint8
}

func (f *berFormState) hasFlag(flag uint16) bool { return f != nil && f.flags&flag != 0 }
func (f *berFormState) setFlag(flag uint16)      { f.flags |= flag }
func (f *berFormState) markPreserve()            { f.flags |= formFlagPreserve }

func (f *berFormState) forcedGeneratedMode() generatedDecodeMode {
	if f == nil {
		return generatedModeAdaptive
	}
	if f.flags&formFlagForceLight != 0 {
		return generatedModeLight
	}
	if f.flags&formFlagForceProof != 0 {
		return generatedModeProof
	}
	return generatedModeAdaptive
}

func (f *berFormState) rootInputSlice() []byte {
	if f == nil || f.rootLen == 0 || f.rootData == nil {
		return nil
	}
	return unsafe.Slice(f.rootData, f.rootLen)
}

func (f *berFormState) setRootInput(data []byte) {
	if len(data) == 0 {
		f.rootData = nil
		f.rootLen = 0
		return
	}
	f.rootData = &data[0]
	f.rootLen = len(data)
}

func (f *berFormState) lightOwnedSlice() []byte {
	if f == nil {
		return nil
	}
	if f.flags&formFlagLightOwnsRoot != 0 {
		return f.rootInputSlice()
	}
	if f.proof != nil && f.flags&formFlagLightActive != 0 {
		return f.proof.rootSource.owned
	}
	return nil
}

func (f *berFormState) setLightOwned(owned []byte, isRoot bool) {
	if isRoot {
		f.setRootInput(owned)
		f.flags |= formFlagLightOwnsRoot
		f.flags &^= formFlagProofOwnsRoot
		if f.proof != nil && f.flags&formFlagLightActive != 0 {
			f.proof.rootSource.owned = nil
		}
		return
	}
	f.flags &^= formFlagLightOwnsRoot
	f.ensureProof().rootSource.owned = owned
}

func (f *berFormState) lightReplayState() *ReplayState {
	if f == nil || f.proof == nil || f.flags&formFlagLightActive == 0 {
		return nil
	}
	return f.proof.rootSource.replay
}

func (f *berFormState) lightReplayOwned() []byte {
	if f == nil || f.proof == nil || f.flags&formFlagLightActive == 0 {
		return nil
	}
	return f.proof.rootSource.validated
}

func (f *berFormState) setLightReplayOwned(buf []byte) {
	f.ensureProof().rootSource.validated = buf
}

func (f *berFormState) lastCapturedNode() *ReplayNode {
	if lr := f.lightReplayState(); lr != nil {
		return lr.lastCaptured
	}
	return nil
}

func (f *berFormState) ensureProof() *berFormProof {
	if f.proof == nil {
		if f.hasFlag(formFlagPooledProof) {
			bp := berProofPool.Get().(*berPooledProof)
			bp.proof.pooled = bp
			bp.proof.inlineBytes = &bp.bytes
			f.proof = &bp.proof
			if f.inlineProv == nil {
				f.inlineProv = &bp.inlineProv[0]
				f.inlineProvCap = pooledWireProvCap
			}
		} else {
			f.proof = new(berFormProof)
		}
	}
	return f.proof
}

func (f *berFormState) proofOwned() []byte {
	if f == nil {
		return nil
	}
	if f.flags&formFlagProofOwnsRoot != 0 {
		return f.rootInputSlice()
	}
	if f.proof != nil && f.flags&formFlagLightActive == 0 && !f.proof.rootSource.prepared {
		return f.proof.rootSource.owned
	}
	return nil
}

func (f *berFormState) setProofOwned(owned []byte) {
	if f.rootLen == 0 {
		f.setRootInput(owned)
		f.flags |= formFlagProofOwnsRoot
		f.flags &^= formFlagLightOwnsRoot
		return
	}
	if sameBERSlice(f.rootInputSlice(), owned) {
		f.flags |= formFlagProofOwnsRoot
		f.flags &^= formFlagLightOwnsRoot
		return
	}
	f.flags &^= formFlagProofOwnsRoot
	f.ensureProof().rootSource.owned = owned
}

func (f *berFormState) clearProofOwned() {
	f.flags &^= formFlagProofOwnsRoot
}

func (f *berFormState) proofValidated() *validatedBERSource {
	if f == nil || f.proof == nil || f.flags&formFlagLightActive != 0 || f.proof.rootSource.validated == nil {
		return nil
	}
	return &f.proof.rootSource
}

func (f *berFormState) ensureDiag() *berFormDiagnostics {
	if f.diag == nil {
		f.diag = new(berFormDiagnostics)
		f.flushInlineProvenance(f.diag)
	}
	return f.diag
}

func (f *berFormState) hasDeferred() bool {
	return f != nil && f.diag != nil && len(f.diag.deferredOrder) != 0
}

func (f *berFormState) hasProvenance() bool {
	if f == nil {
		return false
	}
	if f.diag != nil {
		return f.diag.provenance.root != nil
	}
	return f.inlineProv != nil && f.inlineProvCount != 0
}

// inlineWireProvenance stores a header+body or full-clone provenance entry
// lazily on berFormState for the lifetime of a single decode, avoiding
// red-black tree and weak-pointer allocations in the common shallow case.
type inlineWireProvenance struct {
	dst     *byte
	hdrSrc  *byte
	bodySrc *byte
	dstLen  uint32
	hdrLen  uint32
}

type berFormOption struct{ state *berFormState }

func (option berFormOption) applyDecode(config *decodeConfig) error {
	config.form = option.state
	if mode := option.state.forcedGeneratedMode(); mode != generatedModeAdaptive {
		config.generatedMode = mode
	}
	return nil
}

// trackedFormStorage colocates a root decode's form tracker and singleton
// form option slice into one 64-byte allocation.
type trackedFormStorage struct {
	state      berFormState
	formOption [1]DecodeOption
}

// TrackBERForm shares one form marker across a generated value and its children.
// X.690 (02/2021) §§8.1.3, 8.7.3 and 10.2 allow BER forms that DER forbids.
func TrackBERForm(options []DecodeOption) []DecodeOption {
	if len(options) == 0 {
		storage := new(trackedFormStorage)
		storage.formOption[0] = berFormOption{state: &storage.state}
		return storage.formOption[:]
	}
	if len(options) == 1 {
		if mode, ok := options[0].(generatedModeOption); ok {
			storage := new(trackedFormStorage)
			switch mode.mode {
			case generatedModeLight:
				storage.state.setFlag(formFlagForceLight)
			case generatedModeProof:
				storage.state.setFlag(formFlagForceProof)
			}
			storage.formOption[0] = berFormOption{state: &storage.state}
			return storage.formOption[:]
		}
	}
	for i, option := range options {
		if diagnostic, ok := option.(diagnosticChildOption); ok {
			if generatedDecodeHasForm(diagnostic.options) {
				return options
			}
			tracked := append([]DecodeOption(nil), options...)
			diagnostic.options = TrackBERForm(diagnostic.options)
			tracked[i] = diagnostic
			return tracked
		}
		if _, ok := option.(*generatedDecodeOption); ok {
			return options
		}
		if _, ok := option.(berFormOption); ok {
			return options
		}
	}
	storage := new(trackedFormStorage)
	tracked := make([]DecodeOption, len(options)+1)
	copy(tracked, options)
	tracked[len(options)] = berFormOption{state: &storage.state}
	return tracked
}

func generatedDecodeHasForm(options []DecodeOption) bool {
	for _, option := range options {
		switch value := option.(type) {
		case diagnosticChildOption:
			if generatedDecodeHasForm(value.options) {
				return true
			}
		case *generatedDecodeOption, berFormOption:
			return true
		}
	}
	return false
}

// MarkBERNonCanonical records a valid BER form that a schema-aware decoder
// knows the canonical encoder will change, such as an implicit constructed string.
func MarkBERNonCanonical(options []DecodeOption) {
	for _, option := range options {
		if diagnostic, ok := option.(diagnosticChildOption); ok {
			MarkBERNonCanonical(diagnostic.options)
			return
		}
		if context, ok := option.(*generatedDecodeOption); ok && context != nil {
			if form := context.formState(); form != nil {
				form.markPreserve()
				return
			}
		}
		if form, ok := option.(berFormOption); ok {
			form.state.markPreserve()
			return
		}
	}
}

// BERNeedsPreservation reports whether decoding found a BER form that needs
// the received bytes for an exact unchanged-value re-encode.
func BERNeedsPreservation(options []DecodeOption) bool {
	if len(options) == 1 {
		if context, ok := options[0].(*generatedDecodeOption); ok && context != nil {
			form := context.formState()
			if form.hasFlag(formFlagPreserve) {
				return true
			}
			if !context.isChild && form != nil && form.hasFlag(formFlagGeneratedPreflight) {
				form.setFlag(formFlagCompleted)
			}
			return false
		}
		if form, ok := options[0].(berFormOption); ok {
			if form.state.hasFlag(formFlagPreserve) {
				return true
			}
			if form.state != nil && form.state.hasFlag(formFlagLightActive) {
				form.state.setFlag(formFlagCompleted)
			}
			return false
		}
	}
	for _, option := range options {
		if diagnostic, ok := option.(diagnosticChildOption); ok {
			return BERNeedsPreservation(diagnostic.options)
		}
		if context, ok := option.(*generatedDecodeOption); ok && context != nil {
			if form := context.formState(); form != nil {
				if form.hasFlag(formFlagPreserve) {
					return true
				}
				if !context.isChild && form.hasFlag(formFlagGeneratedPreflight) {
					form.setFlag(formFlagCompleted)
				}
				return false
			}
		}
		if form, ok := option.(berFormOption); ok {
			return form.state.hasFlag(formFlagPreserve)
		}
	}
	return false
}

// MarkBERSetOrder preserves a BER SET when its received component order differs
// from the generated encoder's schema order, or a component is unknown. BER
// permits any component order; DER sorts by tag (X.690 (02/2021) §§8.11.2,
// 10.3). Erratum 1 (09/2021) changes only the high-tag-number figure.
// schemaPosition maps known tags to schema positions (CHOICE tags share one).
// Generated decoders remove any EXPLICIT type wrapper before calling this helper.
func MarkBERSetOrder(data []byte, schemaPosition func(tag.Tag) int, options ...DecodeOption) error {
	// Generated decoders normally pass only their form marker. Resolve that
	// directly so a schema-order SET does not allocate for every child scan.
	limits := DefaultDecodeLimits()
	var form *berFormState
	if len(options) == 1 {
		if marker, ok := options[0].(berFormOption); ok {
			form = marker.state
		} else if context, ok := options[0].(*generatedDecodeOption); ok && context != nil && context.validated {
			limits, form = context.decodeLimits(), context.formState()
		} else {
			config, err := decodeOptions(options)
			if err != nil {
				return err
			}
			limits, form = config.limits, config.form
		}
	} else if len(options) != 0 {
		config, err := decodeOptions(options)
		if err != nil {
			return err
		}
		limits, form = config.limits, config.form
	}
	if schemaPosition == nil {
		return ErrInvalidValue
	}
	outer, total, contents, err := decodeTLV(data, limits, form)
	if err != nil {
		return err
	}
	if total != len(data) || !outer.Constructed {
		return ErrInvalidValue
	}
	previous := -1
	for offset := 0; offset < len(contents); {
		current, used, _, childErr := decodeTLV(contents[offset:], limits, form)
		if childErr != nil {
			return childErr
		}
		if used <= 0 || used > len(contents)-offset {
			return ErrInvalidLength
		}
		position := schemaPosition(current)
		if position < 0 || position <= previous {
			MarkBERNonCanonical(options)
			return nil
		}
		previous = position
		offset += used
	}
	return nil
}

// PreserveEncodedBER returns the original BER when replay is enabled and the
// current typed value still encodes to its decode-time snapshot. X.690
// (02/2021) §§8.1.3, 8.7.3 permit multiple length forms and constructed string
// segmentations.
func PreserveEncodedBER(encoded, original, snapshot []byte, options []EncodeOption) []byte {
	if BERReplayEnabled(options) && original != nil && bytes.Equal(encoded, snapshot) {
		return append([]byte(nil), original...)
	}
	return encoded
}

// A component checks its complete inherited and local SIZE constraints. The
// child collection omits only its own outer SIZE checks, retaining all element
// validation. X.680 (02/2021) §§51.5.3–51.5.4, 51.8.4.
// A new Child*Options path resets this flag so nested elements check their SIZE.
type parentCollectionSizeOption struct{}

func (parentCollectionSizeOption) applyDecode(config *decodeConfig) error {
	config.collectionSizeChecked = true
	return nil
}
func (parentCollectionSizeOption) applyEncode(config *encodeConfig) error {
	config.collectionSizeChecked = true
	return nil
}

// ParentCollectionSizeDecodeOptions marks a child whose parent checks its SIZE.
func ParentCollectionSizeDecodeOptions(options []DecodeOption) []DecodeOption {
	if len(options) == 1 {
		switch opt := options[0].(type) {
		case *generatedDecodeOption:
			if opt != nil && (opt.formState() == nil || !opt.formState().hasFlag(formFlagCompleted)) {
				storage := new(generatedDecodeContextStorage)
				child := &storage.context
				if opt.isChild {
					*child = *opt
					child.collectionSizeChecked = true
				} else {
					*child = generatedDecodeOption{
						source:                opt.source,
						config:                opt.config,
						form:                  opt.form,
						parent:                opt,
						light:                 opt.light,
						hasPath:               opt.hasPath,
						collectionSizeChecked: true,
						validated:             opt.validated,
						isChild:               true,
						isSizeOnly:            true,
					}
				}
				storage.options[0] = child
				return storage.options[:]
			}
		case berFormOption:
			if opt.state != nil && opt.state.hasFlag(formFlagLightActive) && !opt.state.hasFlag(formFlagCompleted) {
				storage := new(generatedDecodeContextStorage)
				child := &storage.context
				*child = generatedDecodeOption{
					form:                  opt.state,
					light:                 true,
					collectionSizeChecked: true,
					validated:             true,
					isChild:               true,
					isSizeOnly:            true,
				}
				storage.options[0] = child
				return storage.options[:]
			}
		}
	}
	return append(append([]DecodeOption(nil), options...), parentCollectionSizeOption{})
}

// ParentCollectionSizeEncodeOptions marks a child whose parent checks its SIZE.
func ParentCollectionSizeEncodeOptions(options []EncodeOption) []EncodeOption {
	return append(append([]EncodeOption(nil), options...), parentCollectionSizeOption{})
}

// CheckDecodedCollectionLength reports a standalone assignment name only at
// the root. Nested collections use the existing ASN.1 component/element path.
func CheckDecodedCollectionLength(options []DecodeOption, assignment, constraint string, observed int) error {
	config, err := decodeOptions(options)
	if err != nil {
		return err
	}
	if config.collectionSizeChecked {
		return nil
	}
	if config.hasPath {
		assignment = ""
	}
	return CheckDecodedLength(options, assignment, constraint, observed)
}

// CheckEncodedCollectionLength is the encoder counterpart.
func CheckEncodedCollectionLength(options []EncodeOption, assignment, constraint string, observed int) error {
	config, err := encodeOptions(options)
	if err != nil {
		return err
	}
	if config.collectionSizeChecked {
		return nil
	}
	if config.hasPath {
		assignment = ""
	}
	return CheckEncodedLength(options, assignment, constraint, observed)
}
