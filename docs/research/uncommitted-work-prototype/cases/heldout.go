package cases

// HeldOut families were chosen before any rule code existed: within each of three strata
// (harmful, ordinary work, edges), families are taken in order of sha256("232:"+family)
// until at least 30% of that stratum's cases are covered. 66 of 176 cases.
var HeldOut = map[string]bool{
	"hidden-shell": true, "git-other": true, "overwrite": true, "inplace": true,
	"work-git": true, "work-sed": true,
	"edge-nogit": true, "edge-nested": true,
}
