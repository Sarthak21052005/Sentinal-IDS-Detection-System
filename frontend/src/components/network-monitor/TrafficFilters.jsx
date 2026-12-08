
import { Search, X } from 'lucide-react'

export default function TrafficFilters({
  filters,
  onFilterChange,
  onReset,
}) {
  return (
    <div className="traffic-filters">
      <div className="traffic-filter-field">
        <label htmlFor="traffic-protocol">Protocol</label>

        <select
          id="traffic-protocol"
          value={filters.protocol}
          onChange={(event) =>
            onFilterChange('protocol', event.target.value)
          }
        >
          <option value="ALL">All Protocols</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
          <option value="DNS">DNS</option>
          <option value="ARP">ARP</option>
          <option value="ICMP">ICMP</option>
          <option value="IP">IPv4</option>
          <option value="IPv6">IPv6</option>
        </select>
      </div>

      <div className="traffic-filter-field traffic-search-field">
        <label htmlFor="traffic-ip-search">IP Address</label>

        <div className="traffic-search-input">
          <Search size={17} />

          <input
            id="traffic-ip-search"
            type="text"
            placeholder="Search source or destination IP..."
            value={filters.ip}
            onChange={(event) =>
              onFilterChange('ip', event.target.value)
            }
          />
        </div>
      </div>

      <div className="traffic-filter-field">
        <label htmlFor="traffic-interface">Interface</label>

        <select
          id="traffic-interface"
          value={filters.interface}
          onChange={(event) =>
            onFilterChange('interface', event.target.value)
          }
        >
          <option value="ALL">All Interfaces</option>
          <option value="enp0s8">enp0s8</option>
          <option value="enp0s9">enp0s9</option>
        </select>
      </div>

      <button
        type="button"
        className="secondary-button traffic-reset-button"
        onClick={onReset}
      >
        <X size={16} />
        Reset Filters
      </button>
    </div>
  )
}
