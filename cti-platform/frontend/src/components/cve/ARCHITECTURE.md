# CVE Tab Component Architecture

## Component Hierarchy

```
CVETab (Main Orchestrator)
├── CVEImportControl (external)
├── DataFreshnessIndicator (external)
├── CVEProviderSelector
│   └── Year Filter (conditional)
├── CVEStats
│   ├── Total CVEs Card
│   ├── GRAVISSIMO Card (conditional)
│   ├── Critical Card
│   ├── High Card
│   └── Medium Card
├── CVEFilters
│   ├── Search Form
│   │   ├── Search Input
│   │   ├── Category Selector (conditional)
│   │   ├── Search Button
│   │   ├── Refresh Button
│   │   ├── Filters Toggle
│   │   └── Export Dropdown (CSV/JSON)
│   ├── VendorFilter (conditional, external)
│   ├── SortControls (external)
│   ├── Advanced Filters Panel (conditional)
│   │   ├── CVSS Range Sliders
│   │   ├── Product/Vendor Input
│   │   └── Active Filters Summary
│   └── Severity Filter Buttons
├── Error Alert (conditional)
├── CVETimeline
│   └── Recharts AreaChart
├── Grid Layout (2 columns on XL screens)
│   ├── CVEDataGrid (Left, 2/3 width)
│   │   ├── CVE Rows (virtual scrolling)
│   │   │   └── CVERow (memoized)
│   │   │       ├── CVE ID
│   │   │       ├── Severity Badge
│   │   │       ├── CVSS Score
│   │   │       ├── Source Indicators
│   │   │       ├── Threat Indicators
│   │   │       ├── Published Date
│   │   │       ├── Summary
│   │   │       └── Details Button
│   │   └── Load More Button (conditional)
│   │       └── Progress Bar
│   └── CVEDetailPanel (Right, 1/3 width)
│       ├── CVE ID + Copy Button
│       ├── Mock Data Warning (conditional)
│       ├── Description
│       ├── Metadata Grid
│       │   ├── Published
│       │   ├── Modified
│       │   ├── Severity
│       │   └── CVSS Score
│       ├── Official Sources Links
│       │   ├── NVD
│       │   ├── MITRE
│       │   ├── CVE.org
│       │   └── OpenCTI (conditional)
│       ├── Affected Products List
│       └── References List
└── CVEDetailModal (overlay, conditional)
    ├── Modal Header
    │   ├── CVE ID
    │   ├── Severity Badge
    │   ├── CVSS Score
    │   ├── Threat Indicators
    │   └── Close Button
    ├── Modal Body (scrollable)
    │   ├── Description
    │   ├── Metadata Grid
    │   ├── Official Sources
    │   ├── Affected Products
    │   └── References
    └── Modal Footer
        └── Close Button
```

## Data Flow

```
┌─────────────────────────────────────────────────────────────┐
│                         CVETab                               │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              useCVEData (Custom Hook)                  │  │
│  │  ┌──────────────────────────────────────────────────┐ │  │
│  │  │  API Calls                                        │ │  │
│  │  │  - loadCVEs()                                     │ │  │
│  │  │  - loadMoreCVEs()                                 │ │  │
│  │  │  - searchDatabaseCVE()                            │ │  │
│  │  │  - fetchCVEDetails()                              │ │  │
│  │  │  - reloadDbCount()                                │ │  │
│  │  └──────────────────────────────────────────────────┘ │  │
│  │                          │                             │  │
│  │                          ▼                             │  │
│  │  ┌──────────────────────────────────────────────────┐ │  │
│  │  │  State Management                                 │ │  │
│  │  │  - cves[]                                         │ │  │
│  │  │  - loading                                        │ │  │
│  │  │  - error                                          │ │  │
│  │  │  - dbCveCount                                     │ │  │
│  │  │  - hasMore                                        │ │  │
│  │  └──────────────────────────────────────────────────┘ │  │
│  └───────────────────────────────────────────────────────┘  │
│                          │                                   │
│                          ▼                                   │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              Filter & Sort Logic                      │  │
│  │  - severityFilters                                    │  │
│  │  - cvssRange                                          │  │
│  │  - productFilter                                      │  │
│  │  - sortBy / sortDirection                             │  │
│  └───────────────────────────────────────────────────────┘  │
│                          │                                   │
│                          ▼                                   │
│  ┌───────────────────────────────────────────────────────┐  │
│  │         displayedCves (useMemo)                       │  │
│  │  - Apply filters                                      │  │
│  │  - Apply sorting                                      │  │
│  └───────────────────────────────────────────────────────┘  │
│                          │                                   │
│                          ▼                                   │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              Sub-Components                           │  │
│  │  - CVEProviderSelector                                │  │
│  │  - CVEStats                                           │  │
│  │  - CVEFilters                                         │  │
│  │  - CVETimeline                                        │  │
│  │  - CVEDataGrid                                        │  │
│  │  - CVEDetailPanel                                     │  │
│  │  - CVEDetailModal                                     │  │
│  └───────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

## State Management

### Global State (in CVETab)
```javascript
// Provider & Search
provider          → Provider selection (auto, database, vendor, nvd, etc.)
category          → Category selection (Windows, Linux, etc.)
activeKeyword     → Currently active search keyword
searchTerm        → Current search input value
selectedYear      → Year filter for database provider

// Filters
severityFilters   → Array of selected severity levels
cvssRange         → [min, max] CVSS score range
productFilter     → Product/vendor search term
showFiltersPanel  → Toggle for advanced filters panel

// Vendor & Sort
selectedVendors   → Array of selected vendor sources
sortBy            → Sort field (date, severity, cvss)
sortDirection     → Sort direction (asc, desc)

// Selection & Details
selectedCVE       → Currently selected CVE object
cveDetails        → Detailed CVE data from API
detailsLoading    → Loading state for details fetch
showDetailModal   → Toggle for detail modal
```

### Hook State (in useCVEData)
```javascript
cves              → Array of CVE objects
loading           → Loading state for main data
initialized       → First load completed flag
error             → Error message string
lastUpdate        → Timestamp of last data fetch
dbCveCount        → Total count in database
currentLimit      → Current pagination limit
hasMore           → More data available flag
loadingMore       → Loading state for pagination
```

### Computed State (useMemo)
```javascript
severityStats     → Counts by severity level
displayedCves     → Filtered and sorted CVE array
timelineData      → Aggregated timeline data
```

## Event Flow

### 1. Initial Load
```
App Mounts
  → CVETab useEffect (initialized=false)
    → useCVEData.loadCVEs()
      → API Call (based on provider)
        → Update cves state
          → setInitialized(true)
            → Auto-select first CVE
              → useCVEData.fetchCVEDetails()
                → Update cveDetails state
```

### 2. Search Submission
```
User types & submits search
  → handleSearchSubmit()
    → setCategory('custom')
      → Database provider?
        → useCVEData.searchDatabaseCVE()
      → Other provider?
        → useCVEData.loadCVEs()
          → Update cves state
            → Auto-select first result
```

### 3. Filter Change
```
User changes filter
  → Update filter state
    → displayedCves recomputes (useMemo)
      → CVEDataGrid re-renders
        → CVERow memoization prevents unnecessary renders
```

### 4. Provider Change
```
User selects provider
  → handleSelectProvider()
    → setProvider()
      → resetPagination()
        → useEffect triggers
          → useCVEData.loadCVEs()
            → Update cves state
```

### 5. CVE Selection
```
User clicks CVE row
  → handleSelectCVE()
    → setSelectedCVE()
      → setDetailsLoading(true)
        → useCVEData.fetchCVEDetails()
          → setCveDetails()
            → setDetailsLoading(false)
              → CVEDetailPanel updates
```

### 6. Load More
```
User clicks "Load More"
  → handleLoadMore()
    → useCVEData.loadMoreCVEs()
      → Increment currentLimit
        → API call with new limit
          → Append to cves state
            → Update hasMore flag
```

## Memoization Strategy

### React.memo Components
All sub-components use `React.memo` to prevent unnecessary re-renders:
- `CVERow` (in CVEDataGrid)
- `CVEDetailPanel`
- `CVEDetailModal`
- `CVEStats`
- `CVEProviderSelector`
- `CVETimeline`

### useMemo Computations
```javascript
// Heavy computations
severityStats = useMemo(() => buildSeverityStats(cves), [cves])
displayedCves = useMemo(() => filterAndSort(cves, filters), [cves, filters])
timelineData  = useMemo(() => buildTimelineData(cves), [cves])
```

### useCallback Handlers
```javascript
// Prevent child re-renders
handleSearchSubmit    = useCallback(...)
handleRefresh         = useCallback(...)
handleSelectProvider  = useCallback(...)
handleSelectCVE       = useCallback(...)
handleOpenDetailModal = useCallback(...)
handleLoadMore        = useCallback(...)
```

## Virtual Scrolling Implementation

### Current Implementation (CSS-based)
```jsx
<div className="max-h-[600px] overflow-y-auto">
  {cves.map(cve => <CVERow key={cve.id} cve={cve} />)}
</div>
```

**Pros:**
- Simple implementation
- No additional dependencies
- Works well for <1000 items

**Cons:**
- All DOM nodes rendered
- Performance degrades with 1000+ items

### Future: react-window
```jsx
import { FixedSizeList } from 'react-window';

<FixedSizeList
  height={600}
  itemCount={cves.length}
  itemSize={120}
  width="100%"
>
  {({ index, style }) => (
    <div style={style}>
      <CVERow cve={cves[index]} />
    </div>
  )}
</FixedSizeList>
```

**Pros:**
- Only renders visible items
- Excellent performance with 10,000+ items
- Smooth scrolling

**Cons:**
- Additional dependency
- More complex implementation
- Fixed item heights (can use VariableSizeList)

## Performance Optimizations

### 1. Code Splitting
- Each sub-component is a separate file
- Better tree-shaking
- Faster hot module replacement in development

### 2. Lazy Loading (Future)
```javascript
const CVEDetailModal = lazy(() => import('./CVEDetailModal'));
```

### 3. Debouncing (Future)
```javascript
// In CVEFilters
const debouncedSearch = useMemo(
  () => debounce(onSearchChange, 300),
  [onSearchChange]
);
```

### 4. Pagination
- Database provider loads 1000 items initially
- "Load More" adds 100 at a time
- Progress bar shows loading status

### 5. Single-Pass Filtering
```javascript
// One iteration through cves array
const filtered = cves.filter(cve => {
  // All filter checks in single pass
  return severityCheck && cvssCheck && productCheck && textCheck;
});
```

## Error Handling

### API Errors
```javascript
try {
  const response = await loadCVEs(...);
  if (!response.success) {
    setError(response.error);
  }
} catch (err) {
  setError(err.message);
}
```

### Display
```jsx
{error && (
  <div className="error-alert">
    <AlertTriangle />
    <span>{error}</span>
  </div>
)}
```

## Accessibility Considerations

### Current
- Semantic HTML
- Keyboard navigation (buttons, links)
- ARIA labels on interactive elements

### Future Improvements
- Focus management (modal open/close)
- Screen reader announcements
- Keyboard shortcuts
- ARIA live regions for loading states

## Testing Strategy

### Unit Tests
- `useCVEData.test.js` - Hook testing
- `CVEFilters.test.jsx` - Filter logic
- `CVEDataGrid.test.jsx` - Row rendering
- `utils.test.js` - Utility functions

### Integration Tests
- Provider switching
- Search and filter combinations
- Pagination flow
- Export functionality

### E2E Tests
- Full user journey
- Cross-browser compatibility
- Performance benchmarks

## Browser Support

- Chrome/Edge (latest)
- Firefox (latest)
- Safari (latest)
- Mobile browsers (iOS Safari, Chrome Mobile)

## Bundle Size Impact

### Before Refactoring
- Single large component: ~73KB

### After Refactoring
- Main component: ~19KB
- Sub-components: ~8KB each (average)
- Custom hook: ~15KB
- **Total with tree-shaking**: Similar or slightly larger
- **But**: Better code splitting and lazy loading opportunities

## Maintenance Benefits

1. **Easier to understand**: Each file has a single responsibility
2. **Easier to test**: Smaller, focused components
3. **Easier to debug**: Isolate issues to specific components
4. **Easier to extend**: Add features without touching main component
5. **Team collaboration**: Multiple developers can work on different components
6. **Code reviews**: Smaller, focused pull requests
7. **Reusability**: Components can be used in other parts of the app
