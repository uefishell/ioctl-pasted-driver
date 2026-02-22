#pragma once
#include <ntifs.h>

namespace traces
{
    struct PiDDBCacheEntry
    {
        LIST_ENTRY List;
        UNICODE_STRING DriverName;
        ULONG TimeDateStamp;
        NTSTATUS LoadStatus;
        char _0x0028[16];
    };

    typedef struct _MM_UNLOADED_DRIVER
    {
        UNICODE_STRING Name;
        PVOID ModuleStart;
        PVOID ModuleEnd;
        ULONG64 UnloadTime;
    } MM_UNLOADED_DRIVER, * PMM_UNLOADED_DRIVER;

#define MM_UNLOADED_DRIVERS_SIZE 50


    _declspec(noinline) inline PVOID resolve_relative_address(
        PVOID instruction,
        ULONG offset_offset,
        ULONG instruction_size)
    {
        SPOOF_FUNC;
        ULONG_PTR instr = (ULONG_PTR)instruction;
        LONG rip_offset = *(PLONG)(instr + offset_offset);
        PVOID resolved_addr = (PVOID)(instr + instruction_size + rip_offset);
        return resolved_addr;
    }

    _declspec(noinline) inline ULONG64 random_number()
    {
        SPOOF_FUNC;
        LARGE_INTEGER time;
        imports(KeQuerySystemTimePrecise)(&time);
        return time.QuadPart % 1000 + 100;
    }


    _declspec(noinline) inline BOOL locate_piddb(PERESOURCE* lock, PRTL_AVL_TABLE* table)
    {
        SPOOF_FUNC;

        if (!globals::ntos_image_base)
            return FALSE;

        PVOID piddb_lock_ptr = nullptr;
        PVOID piddb_cache_table_ptr = nullptr;

        char win10_pattern[] = "\x8B\xD8\x85\xC0\x0F\x88\x00\x00\x00\x00\x65\x48\x8B\x04\x25\x00\x00\x00\x00\x66\xFF\x88\x00\x00\x00\x00\xB2\x01\x48\x8D\x0D\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x4C\x8B\x00\x24";
        char win10_mask[] = "xxxxxx????xxxxx????xxx????xxxxx????x????xxx";

        auto win10_sig = modules::find_pattern(
            globals::ntos_image_base,
            win10_pattern,
            win10_mask
        );

        if (win10_sig)
        {
            piddb_lock_ptr = (PVOID)((uintptr_t)win10_sig + 28);
        }
        else
        {
            char win11_pattern[] = "\x48\x8B\x0D\x00\x00\x00\x00\x48\x85\xC9\x0F\x85\x00\x00\x00\x00\x48\x8D\x0D\x00\x00\x00\x00\xE8\x00\x00\x00\x00\xE8";
            char win11_mask[] = "xxx????xxxxx????xxx????x????x";

            auto win11_sig = modules::find_pattern(
                globals::ntos_image_base,
                win11_pattern,
                win11_mask
            );

            if (win11_sig)
            {
                piddb_lock_ptr = (PVOID)((uintptr_t)win11_sig + 16);
            }
            else
            {
                print_dbg(_(" [traces] -> Failed to find PiDDB lock\n"));
                return FALSE;
            }
        }

        char cache_pattern[] = "\x66\x03\xD2\x48\x8D\x0D";
        char cache_mask[] = "xxxxxx";

        auto cache_sig = modules::find_pattern(
            globals::ntos_image_base,
            cache_pattern,
            cache_mask
        );

        if (!cache_sig)
        {
            print_dbg(_(" [traces] -> Failed to find PiDDB cache table\n"));
            return FALSE;
        }

        piddb_cache_table_ptr = (PVOID)((uintptr_t)cache_sig + 3);

        *lock = (PERESOURCE)(resolve_relative_address(piddb_lock_ptr, 3, 7));
        *table = (PRTL_AVL_TABLE)(resolve_relative_address(piddb_cache_table_ptr, 3, 7));

        return TRUE;
    }

    _declspec(noinline) inline BOOL clear_piddb_cache(UNICODE_STRING driver_name, ULONG timestamp)
    {
        SPOOF_FUNC;

        PERESOURCE piddb_lock;
        PRTL_AVL_TABLE piddb_cache_table;

        if (!locate_piddb(&piddb_lock, &piddb_cache_table))
        {
            print_dbg(_(" [traces] -> Failed to locate PiDDB\n"));
            return FALSE;
        }

        PiDDBCacheEntry lookup_entry = {};
        lookup_entry.DriverName = driver_name;
        lookup_entry.TimeDateStamp = timestamp;

        imports(ExAcquireResourceExclusiveLite)(piddb_lock, TRUE);

        auto found_entry = (PiDDBCacheEntry*)imports(RtlLookupElementGenericTableAvl)(
            piddb_cache_table,
            &lookup_entry
            );

        if (!found_entry)
        {
            imports(ExReleaseResourceLite)(piddb_lock);
            print_dbg(_(" [traces] -> PiDDB entry not found\n"));
            return FALSE;
        }

        RemoveEntryList(&found_entry->List);

        if (!imports(RtlDeleteElementGenericTableAvl)(piddb_cache_table, found_entry))
        {
            imports(ExReleaseResourceLite)(piddb_lock);
            print_dbg(_(" [traces] -> Failed to delete PiDDB entry\n"));
            return FALSE;
        }

        imports(ExReleaseResourceLite)(piddb_lock);
        print_dbg(_(" [traces] -> PiDDB cache cleared\n"));
        return TRUE;
    }

    _declspec(noinline) inline PMM_UNLOADED_DRIVER get_mmu_address()
    {
        SPOOF_FUNC;

        if (!globals::ntos_image_base)
            return nullptr;

        char pattern[] = "\x4C\x8B\x15\x00\x00\x00\x00\x4C\x8B\xC9";
        char mask[] = "xxx????xxx";

        auto mmu_instr = modules::find_pattern(
            globals::ntos_image_base,
            pattern,
            mask
        );

        if (!mmu_instr)
        {
            print_dbg(_(" [traces] -> Failed to find MMU pattern\n"));
            return nullptr;
        }

        return *(PMM_UNLOADED_DRIVER*)resolve_relative_address((PVOID)mmu_instr, 3, 7);
    }

    _declspec(noinline) inline PULONG get_mml_address()
    {
        SPOOF_FUNC;

        if (!globals::ntos_image_base)
            return nullptr;

        char pattern[] = "\x8B\x05\x00\x00\x00\x00\x83\xF8\x32";
        char mask[] = "xx????xxx";

        auto mml_instr = modules::find_pattern(
            globals::ntos_image_base,
            pattern,
            mask
        );

        if (!mml_instr)
        {
            print_dbg(_(" [traces] -> Failed to find MML pattern\n"));
            return nullptr;
        }

        return (PULONG)resolve_relative_address((PVOID)mml_instr, 2, 6);
    }

    _declspec(noinline) inline BOOL is_unload_empty(PMM_UNLOADED_DRIVER entry)
    {
        SPOOF_FUNC;
        return (entry->Name.MaximumLength == 0 ||
            entry->Name.Length == 0 ||
            entry->Name.Buffer == nullptr);
    }

    _declspec(noinline) inline BOOL is_mmu_filled()
    {
        SPOOF_FUNC;
        auto mmu = get_mmu_address();
        if (!mmu)
            return FALSE;

        for (ULONG i = 0; i < MM_UNLOADED_DRIVERS_SIZE; ++i)
        {
            if (is_unload_empty(&mmu[i]))
                return FALSE;
        }
        return TRUE;
    }

    _declspec(noinline) inline PERESOURCE get_ps_loaded_module_resource()
    {
        SPOOF_FUNC;

        char pattern[] = "\x48\x8B\x0D\x00\x00\x00\x00\x48\x85\xC9\x74\x00\xE8";
        char mask[] = "xxx????xxxx?x";

        auto result = modules::find_pattern(
            globals::ntos_image_base,
            pattern,
            mask
        );

        if (!result)
        {
            print_dbg(_(" [traces] -> Failed to find PsLoadedModuleResource\n"));
            return nullptr;
        }

        return (PERESOURCE)resolve_relative_address((PVOID)result, 3, 7);
    }

    _declspec(noinline) inline BOOL clean_mmu(UNICODE_STRING driver_name)
    {
        SPOOF_FUNC;

        auto ps_loaded = get_ps_loaded_module_resource();
        if (!ps_loaded)
        {
            print_dbg(_(" [traces] -> Failed to get PsLoadedModuleResource\n"));
            return FALSE;
        }

        auto mmu = get_mmu_address();
        auto mml = get_mml_address();

        if (!mmu || !mml)
        {
            print_dbg(_(" [traces] -> Failed to get MMU/MML addresses\n"));
            return FALSE;
        }

        imports(ExAcquireResourceExclusiveLite)(ps_loaded, TRUE);

        BOOLEAN modified = FALSE;
        BOOLEAN filled = is_mmu_filled();

        for (ULONG index = 0; index < MM_UNLOADED_DRIVERS_SIZE; ++index)
        {
            PMM_UNLOADED_DRIVER entry = &mmu[index];
            if (is_unload_empty(entry))
                continue;

            if (modified)
            {
                PMM_UNLOADED_DRIVER prev_entry = &mmu[index - 1];
                CheaX::CRT::kmemcpy(prev_entry, entry, sizeof(MM_UNLOADED_DRIVER));

                if (index == MM_UNLOADED_DRIVERS_SIZE - 1)
                {
                    CheaX::CRT::kmemset(entry, 0, sizeof(MM_UNLOADED_DRIVER));
                }
            }
            else if (imports(RtlEqualUnicodeString)(&driver_name, &entry->Name, TRUE))
            {
                PVOID buffer_pool = entry->Name.Buffer;
                CheaX::CRT::kmemset(entry, 0, sizeof(MM_UNLOADED_DRIVER));
                imports(ExFreePoolWithTag)(buffer_pool, 'TDmM');

                *mml = (filled ? MM_UNLOADED_DRIVERS_SIZE : *mml) - 1;
                modified = TRUE;
            }
        }

        if (modified)
        {
            ULONG64 previous_time = 0;

            for (LONG index = MM_UNLOADED_DRIVERS_SIZE - 2; index >= 0; --index)
            {
                PMM_UNLOADED_DRIVER entry = &mmu[index];
                if (is_unload_empty(entry))
                    continue;

                if (previous_time != 0 && entry->UnloadTime > previous_time)
                {
                    entry->UnloadTime = previous_time - random_number();
                }

                previous_time = entry->UnloadTime;
            }
        }

        imports(ExReleaseResourceLite)(ps_loaded);

        if (modified)
        {
            print_dbg(_(" [traces] -> MMU cleaned\n"));
            return TRUE;
        }

        print_dbg(_(" [traces] -> Driver not found in MMU\n"));
        return FALSE;
    }


    _declspec(noinline) inline BOOL clear_hash_bucket(UNICODE_STRING driver_name)
    {
        SPOOF_FUNC;

        auto ci_base = modules::get_kernel_module(_("ci.dll"));
        if (!ci_base)
        {
            print_dbg(_(" [traces] -> Failed to get ci.dll base\n"));
            return FALSE;
        }

        char pattern_21h1[] = "\x4C\x8D\x35\x00\x00\x00\x00\xE9\x00\x00\x00\x00\x8B\x84\x24";
        char mask_21h1[] = "xxx????x????xxx";

        auto sig_addr = modules::find_pattern(
            ci_base,
            pattern_21h1,
            mask_21h1
        );

        if (!sig_addr)
        {
            char pattern_22h2[] = "\x48\x8B\x1D\x00\x00\x00\x00\xEB\x00\xF7\x43\x40\x00\x20\x00\x00";
            char mask_22h2[] = "xxx????x?xxxxxxx";

            sig_addr = modules::find_pattern(
                ci_base,
                pattern_22h2,
                mask_22h2
            );

            if (!sig_addr)
            {
                print_dbg(_(" [traces] -> Failed to find hash bucket pattern\n"));
                return FALSE;
            }
        }

        const ULONGLONG* g_kernel_hash_bucket_list = (ULONGLONG*)resolve_relative_address(
            (PVOID)sig_addr,
            3,
            7
        );

        if (!g_kernel_hash_bucket_list)
        {
            print_dbg(_(" [traces] -> Failed to resolve hash bucket\n"));
            return FALSE;
        }

        LARGE_INTEGER time;
        imports(KeQuerySystemTimePrecise)(&time);

        BOOL status = FALSE;
        for (ULONGLONG i = *g_kernel_hash_bucket_list; i; i = *(ULONGLONG*)i)
        {
            const PWCHAR ws_name = PWCH(i + 0x48);
            if (wcsstr(ws_name, driver_name.Buffer))
            {
                PUCHAR hash = PUCHAR(i + 0x18);
                for (UINT j = 0; j < 20; j++)
                {
                    hash[j] = UCHAR(imports(RtlRandomEx)(&time.LowPart) % 255);
                }
                status = TRUE;
            }
        }

        if (status)
        {
            print_dbg(_(" [traces] -> Hash bucket cleared\n"));
            return TRUE;
        }

        print_dbg(_(" [traces] -> Driver not found in hash bucket\n"));
        return FALSE;
    }


    _declspec(noinline) inline BOOL clean_traces(const wchar_t* driver_name_str, ULONG timestamp = 0)
    {
        SPOOF_FUNC;

        UNICODE_STRING driver_name;
        imports(RtlInitUnicodeString)(&driver_name, driver_name_str);

        print_dbg(_(" [traces] -> Cleaning traces for: %wZ\n"), &driver_name);

        BOOL piddb_result = clear_piddb_cache(driver_name, timestamp);
        BOOL mmu_result = clean_mmu(driver_name);
        BOOL hash_result = clear_hash_bucket(driver_name);

        print_dbg(_(" [traces] -> PiDDB: %s | MMU: %s | Hash: %s\n"),
            piddb_result ? "OK" : "FAIL",
            mmu_result ? "OK" : "FAIL",
            hash_result ? "OK" : "FAIL");

        return (piddb_result || mmu_result || hash_result);
    }
    _declspec(noinline) inline BOOL clean_traces_auto(PDRIVER_OBJECT driver_obj)
    {
        SPOOF_FUNC;

        if (!driver_obj)
        {
            print_dbg(_(" [traces] -> No driver object, using default name\n"));
            return clean_traces(L"driver.sys", 0);
        }

        if (!driver_obj->DriverSection)
        {
            print_dbg(_(" [traces] -> No driver section, using default name\n"));
            return clean_traces(L"driver.sys", 0);
        }

        PLDR_DATA_TABLE_ENTRY ldr_entry = (PLDR_DATA_TABLE_ENTRY)driver_obj->DriverSection;
        if (!ldr_entry->BaseDllName.Buffer || ldr_entry->BaseDllName.Length == 0)
        {
            print_dbg(_(" [traces] -> Failed to get driver name, using default\n"));
            return clean_traces(L"driver.sys", 0);
        }

        UNICODE_STRING driver_name = ldr_entry->BaseDllName;
        PWCHAR last_backslash = nullptr;

        for (USHORT i = 0; i < driver_name.Length / sizeof(WCHAR); i++)
        {
            if (driver_name.Buffer[i] == L'\\')
                last_backslash = &driver_name.Buffer[i + 1];
        }

        if (last_backslash)
        {
            driver_name.Buffer = last_backslash;
            driver_name.Length = (USHORT)(wcslen(last_backslash) * sizeof(WCHAR));
            driver_name.MaximumLength = driver_name.Length;
        }

        print_dbg(_(" [traces] -> Auto-detected driver: %wZ\n"), &driver_name);

        return clean_traces(driver_name.Buffer, ldr_entry->TimeDateStamp);
    }
}