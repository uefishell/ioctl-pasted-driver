#pragma once
#include <ntifs.h>

namespace request
{
    auto read_physical(uintptr_t address, PVOID buffer, size_t size, size_t* bytes) -> NTSTATUS;
}

void* g_mmonp_MmPfnDatabase = nullptr;

#define PAGE_ALIGN(Va) ((PVOID)((ULONG_PTR)(Va) & ~(PAGE_SIZE - 1)))
typedef union _virt_addr_t
{
    void* value;
    struct
    {
        uintptr_t offset : 12;
        uintptr_t pt_index : 9;
        uintptr_t pd_index : 9;
        uintptr_t pdpt_index : 9;
        uintptr_t pml4_index : 9;
        uintptr_t reserved : 16;
    };
} virt_addr_t, * pvirt_addr_t;

typedef struct _MMPTE_HARDWARE_CR3
{
    struct
    {
        unsigned __int64 Valid : 1;
        unsigned __int64 Dirty1 : 1;
        unsigned __int64 Owner : 1;
        unsigned __int64 WriteThrough : 1;
        unsigned __int64 CacheDisable : 1;
        unsigned __int64 Accessed : 1;
        unsigned __int64 Dirty : 1;
        unsigned __int64 LargePage : 1;
        unsigned __int64 Global : 1;
        unsigned __int64 CopyOnWrite : 1;
        unsigned __int64 Unused : 1;
        unsigned __int64 Write : 1;
        unsigned __int64 PageFrameNumber : 40;
        unsigned __int64 ReservedForSoftware : 4;
        unsigned __int64 WsleAge : 4;
        unsigned __int64 WsleProtection : 3;
        unsigned __int64 NoExecute : 1;
    };
} MMPTE_HARDWARE_CR3, * PMMPTE_HARDWARE_CR3;

typedef struct _MMPTE_CR3
{
    union
    {
        unsigned __int64 Long;
        struct _MMPTE_HARDWARE_CR3 Hard;
    } u;
} MMPTE_CR3, * PMMPTE_CR3;

typedef struct _MI_ACTIVE_PFN
{
    union
    {
        struct
        {
            unsigned __int64 Tradable : 1;
            unsigned __int64 NonPagedBuddy : 43;
        } Leaf;
        unsigned __int64 EntireActiveField;
    };
} MI_ACTIVE_PFN, * PMI_ACTIVE_PFN;

typedef struct _MIPFNBLINK
{
    union
    {
        struct
        {
            unsigned __int64 Blink : 40;
            unsigned __int64 NodeBlinkLow : 19;
            unsigned __int64 TbFlushStamp : 3;
            unsigned __int64 PageBlinkDeleteBit : 1;
            unsigned __int64 PageBlinkLockBit : 1;
        };
        unsigned __int64 EntireField;
    };
} MIPFNBLINK, * PMIPFNBLINK;

typedef struct _MMPFNENTRY1
{
    struct
    {
        unsigned char PageLocation : 3;
        unsigned char WriteInProgress : 1;
        unsigned char Modified : 1;
        unsigned char ReadInProgress : 1;
        unsigned char CacheAttribute : 2;
    };
} MMPFNENTRY1, * PMMPFNENTRY1;

typedef struct _MMPFNENTRY3
{
    struct
    {
        unsigned char Priority : 3;
        unsigned char OnProtectedStandby : 1;
        unsigned char InPageError : 1;
        unsigned char SystemChargedPage : 1;
        unsigned char RemovalRequested : 1;
        unsigned char ParityError : 1;
    };
} MMPFNENTRY3, * PMMPFNENTRY3;

typedef struct _MI_PFN_ULONG5
{
    unsigned long EntireField;
} MI_PFN_ULONG5, * PMI_PFN_ULONG5;

typedef struct _MMPFN_CR3
{
    union
    {
        struct
        {
            union
            {
                struct
                {
                    unsigned __int64 Flink : 40;
                    unsigned __int64 NodeFlinkLow : 24;
                };
                struct _MI_ACTIVE_PFN Active;
            } u1;
            union
            {
                struct _MMPTE_CR3* PteAddress;
                unsigned __int64 PteLong;
            };
            struct _MMPTE_CR3 OriginalPte;
        };
    };
    struct _MIPFNBLINK u2;
    union
    {
        struct
        {
            unsigned short ReferenceCount;
            struct _MMPFNENTRY1 e1;
            struct _MMPFNENTRY3 e3;
        };
    } u3;
    struct _MI_PFN_ULONG5 u5;
    union
    {
        struct
        {
            unsigned __int64 PteFrame : 40;
            unsigned __int64 ResidentPage : 1;
            unsigned __int64 Unused1 : 1;
            unsigned __int64 Unused2 : 1;
            unsigned __int64 Partition : 10;
            unsigned __int64 FileOnly : 1;
            unsigned __int64 PfnExists : 1;
            unsigned __int64 NodeFlinkHigh : 5;
            unsigned __int64 PageIdentity : 3;
            unsigned __int64 PrototypePte : 1;
        };
        unsigned __int64 EntireField;
    } u4;
} MMPFN_CR3, * PMMPFN_CR3;

namespace request
{
    static UCHAR* split_memory(
        const UCHAR* searchBase,
        SIZE_T searchSize,
        const UCHAR* pattern,
        SIZE_T PatternSize)
    {
        SPOOF_FUNC;
        for (SIZE_T i = 0; i <= searchSize - PatternSize; ++i)
        {
            SIZE_T j = 0;
            for (; j < PatternSize; ++j)
            {
                if (searchBase[i + j] != pattern[j])
                    break;
            }

            if (j == PatternSize)
                return const_cast<UCHAR*>(&searchBase[i]);
        }

        return nullptr;
    }

    static NTSTATUS init_mmpfn_database()
    {
        SPOOF_FUNC;

        if (g_mmonp_MmPfnDatabase)
        return STATUS_SUCCESS;

        static const UCHAR kPatternWin10x64[] = {
            0x48, 0x8B, 0xC1,        // mov rax, rcx
            0x48, 0xC1, 0xE8, 0x0C,  // shr rax, 0Ch
            0x48, 0x8D, 0x14, 0x40,  // lea rdx, [rax + rax * 2]
            0x48, 0x03, 0xD2,        // add rdx, rdx
            0x48, 0xB8,              // mov rax, 0FFFFFA8000000008h
        };

        const auto p_MmGetVirtualForPhysical = reinterpret_cast<UCHAR*>(
            imports(MmGetVirtualForPhysical));

        if (!p_MmGetVirtualForPhysical)
        {
            print_dbg(_(" [cr3] -> MmGetVirtualForPhysical not found\n"));
            return STATUS_PROCEDURE_NOT_FOUND;
        }

        auto found = split_memory(
            p_MmGetVirtualForPhysical,
            0x20,
            kPatternWin10x64,
            sizeof(kPatternWin10x64));

        if (!found)
        {
            print_dbg(_(" [cr3] -> Pattern not found in MmGetVirtualForPhysical\n"));
            return STATUS_UNSUCCESSFUL;
        }

        found += sizeof(kPatternWin10x64);
        g_mmonp_MmPfnDatabase = *reinterpret_cast<void**>(found);
        g_mmonp_MmPfnDatabase = PAGE_ALIGN(g_mmonp_MmPfnDatabase);

        print_dbg(_(" [cr3] -> MmPfn Database: 0x%p\n"), g_mmonp_MmPfnDatabase);
        return STATUS_SUCCESS;
    }

    static uintptr_t dirbase_from_base_address(void* base)
    {
        SPOOF_FUNC;

        if (!NT_SUCCESS(init_mmpfn_database()))
            return 0;

        virt_addr_t virt_base{};
        virt_base.value = base;

        size_t read{};

        auto ranges = imports(MmGetPhysicalMemoryRanges)();
        if (!ranges)
        {
            print_dbg(_(" [cr3] -> MmGetPhysicalMemoryRanges failed\n"));
            return 0;
        }

        for (int i = 0;; i++)
        {
            auto elem = &ranges[i];

            if (!elem->BaseAddress.QuadPart || !elem->NumberOfBytes.QuadPart)
                break;

            uintptr_t current_phys_address = elem->BaseAddress.QuadPart;

            for (int j = 0; j < (elem->NumberOfBytes.QuadPart / 0x1000); j++, current_phys_address += 0x1000)
            {
                _MMPFN_CR3* pnfinfo = (_MMPFN_CR3*)((uintptr_t)g_mmonp_MmPfnDatabase + (current_phys_address >> 12) * sizeof(_MMPFN_CR3));

                if (pnfinfo->u4.PteFrame == (current_phys_address >> 12))
                {
                    MMPTE_CR3 pml4e{};
                    if (!NT_SUCCESS(read_physical(current_phys_address + 8 * virt_base.pml4_index, &pml4e, 8, &read)))
                        continue;

                    if (!pml4e.u.Hard.Valid)
                        continue;

                    MMPTE_CR3 pdpte{};
                    if (!NT_SUCCESS(read_physical((pml4e.u.Hard.PageFrameNumber << 12) + 8 * virt_base.pdpt_index, &pdpte, 8, &read)))
                        continue;

                    if (!pdpte.u.Hard.Valid)
                        continue;

                    MMPTE_CR3 pde{};
                    if (!NT_SUCCESS(read_physical((pdpte.u.Hard.PageFrameNumber << 12) + 8 * virt_base.pd_index, &pde, 8, &read)))
                        continue;

                    if (!pde.u.Hard.Valid)
                        continue;

                    MMPTE_CR3 pte{};
                    if (!NT_SUCCESS(read_physical((pde.u.Hard.PageFrameNumber << 12) + 8 * virt_base.pt_index, &pte, 8, &read)))
                        continue;

                    if (!pte.u.Hard.Valid)
                        continue;

                    print_dbg(_(" [cr3] -> Found CR3: 0x%llx for base 0x%p\n"), current_phys_address, base);
                    return current_phys_address;
                }
            }
        }

        print_dbg(_(" [cr3] -> Failed to find CR3 for base 0x%p\n"), base);
        return 0;
    }
}