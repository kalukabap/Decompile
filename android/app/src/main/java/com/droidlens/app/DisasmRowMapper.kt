package com.droidlens.app

/**
 * Virtualizes the entire Disassembly view (every function banner + every instruction across all
 * executable CodeRegions) in O(F) memory instead of O(N) instructions, so scrolling a 50MB `.so`
 * with 2,000,000+ instructions uses <1MB RAM and decodes only visible rows on demand.
 */
class DisasmRowMapper(private val binary: LoadedBinary) {

    sealed class MappedRow {
        data class Banner(val func: ElfFunction) : MappedRow()
        data class Code(val globalInsnIdx: Int) : MappedRow()
    }

    // Sorted parallel arrays of function banners that map to valid instruction indices
    private val bannerInsnIndices: IntArray
    private val bannerRowPositions: IntArray
    private val bannerFuncs: Array<ElfFunction>

    val totalRowCount: Int

    init {
        val pairs = ArrayList<Pair<Int, ElfFunction>>(binary.functions.size)
        for (f in binary.functions) {
            val insnIdx = binary.addrToInsnIndex(f.addr)
            if (insnIdx != null) {
                pairs.add(insnIdx to f)
            }
        }
        pairs.sortBy { it.first }

        // Deduplicate if two functions somehow share an instruction index
        val unique = ArrayList<Pair<Int, ElfFunction>>(pairs.size)
        var lastIdx = -1
        for (p in pairs) {
            if (p.first != lastIdx) {
                unique.add(p)
                lastIdx = p.first
            }
        }

        bannerInsnIndices = IntArray(unique.size)
        bannerRowPositions = IntArray(unique.size)
        bannerFuncs = Array(unique.size) { unique[it].second }

        for (k in unique.indices) {
            val insnIdx = unique[k].first
            bannerInsnIndices[k] = insnIdx
            // Row position of banner k is insnIdx + k (k prior banners inserted before it)
            bannerRowPositions[k] = insnIdx + k
        }
        totalRowCount = binary.totalInsnCount + unique.size
    }

    fun getRow(position: Int): MappedRow? {
        if (position < 0 || position >= totalRowCount) return null
        if (bannerRowPositions.isEmpty()) {
            return MappedRow.Code(position)
        }
        // Binary search bannerRowPositions for position
        var lo = 0
        var hi = bannerRowPositions.size - 1
        var bannersBefore = 0
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val bRow = bannerRowPositions[mid]
            if (bRow == position) {
                return MappedRow.Banner(bannerFuncs[mid])
            } else if (bRow < position) {
                bannersBefore = mid + 1
                lo = mid + 1
            } else {
                hi = mid - 1
            }
        }
        val insnIdx = position - bannersBefore
        if (insnIdx < 0 || insnIdx >= binary.totalInsnCount) return null
        return MappedRow.Code(insnIdx)
    }

    fun rowPositionForAddr(addr: Long): Int? {
        val insnIdx = binary.addrToInsnIndex(addr) ?: return null
        if (bannerInsnIndices.isEmpty()) return insnIdx
        // Count how many banners have insnIndex <= insnIdx
        var lo = 0
        var hi = bannerInsnIndices.size - 1
        var countLe = 0
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            if (bannerInsnIndices[mid] <= insnIdx) {
                countLe = mid + 1
                lo = mid + 1
            } else {
                hi = mid - 1
            }
        }
        // If there is a banner at this exact instruction, return the banner row so header is visible
        if (countLe > 0 && bannerInsnIndices[countLe - 1] == insnIdx) {
            return bannerRowPositions[countLe - 1]
        }
        return insnIdx + countLe
    }
}
