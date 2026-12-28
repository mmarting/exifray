package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// A workbook as every spreadsheet format describes it, so that .xlsx, .xls and
// .ods share the same comparison between what is shown and what is not.

type bookCell struct {
	row, col int
	text     string
	formula  bool
}

type bookSheet struct {
	name  string
	state string // "", "hidden" or "veryHidden"
	cells []bookCell

	hiddenRows map[int]bool
	hiddenCols map[int]bool
	filtered   bool // the rows are hidden by a filter
	// lookup is set when a visible sheet offers this one as a drop-down list
	// or takes values from it, so the reader does get to see some of it.
	lookup bool
}

func (s *bookSheet) visible() bool { return s.state == "" || s.state == "visible" }

// bookTable is a copy of data that is not a sheet: the cache of a pivot table
// or the cells of a linked workbook.
type bookTable struct {
	source  string // sheet or file that the data came from
	columns []string
	rows    int
	values  []string
}

type book struct {
	sheets   []*bookSheet
	pivots   []bookTable
	external []bookTable
	// partial is set when the workbook is too big to read whole. Then nothing
	// can be said about what the reader does not see.
	partial bool
}

const (
	maxBookCells  = 2500000
	maxTableCells = 400000
	maxBookSheets = 300
)

func (b *book) sheet(name string) *bookSheet {
	for _, s := range b.sheets {
		if strings.EqualFold(s.name, name) {
			return s
		}
	}
	return nil
}

// shown collects the text that a reader of the workbook can see.
func (b *book) shown() valueSet {
	v := valueSet{}
	for _, s := range b.sheets {
		if !s.visible() {
			continue
		}
		for _, c := range s.cells {
			if !s.hiddenRows[c.row] && !s.hiddenCols[c.col] {
				v.add(c.text)
			}
		}
	}
	return v
}

func (b *book) visibleNames() []string {
	var out []string
	for _, s := range b.sheets {
		if s.visible() {
			out = append(out, s.name)
		}
	}
	return out
}

// headerRow returns the first row that looks like a row of titles.
func headerRow(cells []bookCell) (int, []string) {
	rows := map[int][]string{}
	var order []int
	for _, c := range cells {
		if _, ok := rows[c.row]; !ok {
			if len(order) >= 15 {
				break
			}
			order = append(order, c.row)
		}
		rows[c.row] = append(rows[c.row], c.text)
	}
	for _, r := range order {
		words := 0
		for _, t := range rows[r] {
			if len(t) > 1 && len(t) <= 60 && !looksNumeric(t) {
				words++
			}
		}
		if words >= 2 && words*2 >= len(rows[r]) {
			return r, rows[r]
		}
	}
	return -1, nil
}

func looksNumeric(s string) bool {
	for _, r := range s {
		if (r < '0' || r > '9') && !strings.ContainsRune(".,-+%eE$€£/: ", r) {
			return false
		}
	}
	return true
}

// helperCells is true for hidden cells that are calculated from the ones in
// view, or that are only figures, such as the older quarters of a table.
func helperCells(cells []bookCell) bool {
	formulas, numbers := 0, 0
	for _, c := range cells {
		if c.formula {
			formulas++
		}
		if looksNumeric(c.text) {
			numbers++
		}
	}
	return formulas*2 > len(cells) || numbers*10 >= len(cells)*9
}

func countRows(cells []bookCell) int {
	rows := map[int]bool{}
	for _, c := range cells {
		rows[c.row] = true
	}
	return len(rows)
}

func cellTexts(cells []bookCell) []string {
	out := make([]string, len(cells))
	for i, c := range cells {
		out[i] = c.text
	}
	return out
}

// hiddenItems compares the workbook with itself. shown is what the reader sees
// around it, and embedded says that the workbook is inside another document.
func (b *book) hiddenItems() []HiddenItem {
	var out []HiddenItem
	shown := b.shown()
	names := b.visibleNames()
	sees := plural(len(names), "sheet", "sheets")
	if len(names) > 0 {
		sees += ": " + quoteNames(names, 5)
	}

	if b.partial {
		return nil
	}
	add := func(kind, sees, where string, columns, values []string, rows int, quiet bool) {
		left := shown.unseen(values)
		if len(left) == 0 {
			return
		}
		data := dataKinds(columns, left, rows)
		if len(left) == 1 && len(data) == 0 && (kind == hiddenRows || kind == hiddenColumns) {
			return // the unit of a table, or a title that was changed
		}
		sev := severityOf(data, len(left))
		if quiet && len(data) == 0 {
			sev = SeverityInfo
		}
		out = append(out, HiddenItem{
			Kind: kind, Severity: sev, Sees: sees,
			Has:   where + ", " + plural(len(left), "value", "values") + " shown nowhere else",
			Count: len(left), Columns: cleanColumns(columns), Data: data, Sample: sampleOf(left),
		})
	}

	for _, s := range b.sheets {
		if !s.visible() {
			if len(s.cells) == 0 {
				continue
			}
			_, cols := headerRow(s.cells)
			label := "hidden sheet"
			if strings.EqualFold(s.state, "veryHidden") {
				// Excel does not list these in the Unhide dialog.
				label = "very hidden sheet"
			}
			rows := countRows(s.cells)
			add(hiddenSheet, sees, fmt.Sprintf("%s %q with %s", label, s.name, plural(rows, "row", "rows")),
				cols, cellTexts(s.cells), rows, s.lookup)
			continue
		}
		if len(s.hiddenRows) == 0 && len(s.hiddenCols) == 0 {
			continue
		}

		head, titles := headerRow(s.cells)
		titleAt := map[int]string{}
		for _, c := range s.cells {
			if c.row == head {
				titleAt[c.col] = c.text
			}
		}
		var inRows, inCols []bookCell
		var colTitles []string
		titled := map[int]bool{}
		for _, c := range s.cells {
			switch {
			case s.hiddenCols[c.col]:
				inCols = append(inCols, c)
				if t := titleAt[c.col]; t != "" && !titled[c.col] {
					titled[c.col] = true
					colTitles = append(colTitles, t)
				}
			case s.hiddenRows[c.row]:
				inRows = append(inRows, c)
			}
		}
		onSheet := fmt.Sprintf("sheet %q", s.name)
		if len(inRows) > 0 {
			n := countRows(inRows)
			label := plural(n, "hidden row", "hidden rows")
			if s.filtered {
				label = plural(n, "row", "rows") + " left out by a filter"
			}
			add(hiddenRows, onSheet, label, titles, cellTexts(inRows), n, helperCells(inRows))
		}
		if len(inCols) > 0 {
			cols := map[int]bool{}
			for _, c := range inCols {
				cols[c.col] = true
			}
			add(hiddenColumns, onSheet, plural(len(cols), "hidden column", "hidden columns"),
				colTitles, cellTexts(inCols), countRows(inCols), helperCells(inCols))
		}
	}

	for _, p := range b.pivots {
		from := "a source that is not in the file"
		if s := b.sheet(p.source); s != nil {
			from = fmt.Sprintf("sheet %q", s.name)
			if !s.visible() {
				from = fmt.Sprintf("hidden sheet %q", s.name)
			}
		} else if p.source != "" {
			from = fmt.Sprintf("sheet %q, which is no longer in the file", p.source)
		}
		values := p.values[:0:0]
		for _, v := range p.values {
			// The cache writes dates as text and the sheet as a day number.
			if n := excelDay(v); n == "" || !shown.has(n) {
				values = append(values, v)
			}
		}
		add(hiddenPivot, "a pivot table with totals",
			fmt.Sprintf("its %s of source data, from %s", plural(p.rows, "row", "rows"), from),
			p.columns, values, p.rows, false)
	}
	for _, e := range b.external {
		name := e.source
		if name == "" {
			name = "another workbook"
		}
		add(hiddenExternal, "the result of a formula",
			fmt.Sprintf("a copy of the cells of %s", truncateRunes(name, 60)),
			e.columns, e.values, e.rows, true)
	}
	return out
}

// excelDay turns the date of a pivot cache into the number that the cell of a
// sheet has for the same day, or "" when it is not a date.
func excelDay(v string) string {
	t, err := time.Parse("2006-01-02T15:04:05", v)
	if err != nil {
		return ""
	}
	days := t.Sub(time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)).Hours() / 24
	return strconv.FormatFloat(days, 'f', -1, 64)
}
