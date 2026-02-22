#pragma once
#include <ntifs.h>
#include "../driver/communication/interface.h"

namespace request
{
    auto read_physical(
        uintptr_t address,
        PVOID buffer,
        size_t size,
        size_t* bytes) -> NTSTATUS
    {
        SPOOF_FUNC;
        MM_COPY_ADDRESS target_address = { 0 };
        target_address.PhysicalAddress.QuadPart = address;
        return imports(MmCopyMemory)(buffer, target_address, size, MM_COPY_MEMORY_PHYSICAL, bytes);
    }

    auto translate_linear(
        uintptr_t directory_base,
        uintptr_t address) -> uintptr_t
    {
        SPOOF_FUNC;
        directory_base &= ~0xf;

        auto virt_addr = address & ~(~0ul << 12);
        auto pte = ((address >> 12) & (0x1ffll));
        auto pt = ((address >> 21) & (0x1ffll));
        auto pd = ((address >> 30) & (0x1ffll));
        auto pdp = ((address >> 39) & (0x1ffll));
        auto p_mask = ((~0xfull << 8) & 0xfffffffffull);

        size_t readsize = 0;
        uintptr_t pdpe = 0;
        read_physical(directory_base + 8 * pdp, &pdpe, sizeof(pdpe), &readsize);
        if (~pdpe & 1) {
            return 0;
        }

        uintptr_t pde = 0;
        read_physical((pdpe & p_mask) + 8 * pd, &pde, sizeof(pde), &readsize);
        if (~pde & 1) {
            return 0;
        }

        if (pde & 0x80)
        return (pde & (~0ull << 42 >> 12)) + (address & ~(~0ull << 30));

        uintptr_t pteAddr = 0;
        read_physical((pde & p_mask) + 8 * pt, &pteAddr, sizeof(pteAddr), &readsize);
        if (~pteAddr & 1) {
            return 0;
        }

        /* 2MB large page */
        if (pteAddr & 0x80) {
            return (pteAddr & p_mask) + (address & ~(~0ull << 21));
        }

        address = 0;
        read_physical((pteAddr & p_mask) + 8 * pte, &address, sizeof(address), &readsize);
        address &= p_mask;

        if (!address) {
            return 0;
        }

        return address + virt_addr;
    }

    auto find_min(INT32 g, SIZE_T f) -> ULONG64
    {
        SPOOF_FUNC;
        INT32 h = (INT32)f;
        ULONG64 result = 0;

        result = (((g) < (h)) ? (g) : (h));

        return result;
    }

    auto translate_address(invoke_data* request) -> driver::status
    {
        SPOOF_FUNC;
        translate_invoke data = { 0 };

        if (!modules::safe_copy(
            &data,
            request->data,
            sizeof(translate_invoke))) {
            return driver::status::failed_sanity_check;
        }

        if (!data.virtual_address || !data.directory_base)
            return driver::status::failed_sanity_check;

        auto physical_address = translate_linear(
            data.directory_base,
            data.virtual_address);
        if (!physical_address) {
            return driver::status::failed_sanity_check;
        }

        reinterpret_cast<translate_invoke*> (request->data)->physical_address =
            reinterpret_cast<void*>(physical_address);

        return driver::status::successful_operation;
    }

    auto mm_copy_kernel(invoke_data* request) -> driver::status
    {
        SPOOF_FUNC;
        read_kernel_invoke data = { 0 };
        size_t bytes = 0;

        if (!modules::safe_copy(
            &data,
            request->data,
            sizeof(read_kernel_invoke))) {
            return driver::status::failed_sanity_check;
        }

        auto result = read_physical(
            data.address,
            data.buffer,
            data.size,
            &bytes
        );

        if (!NT_SUCCESS(result)) {
            return driver::status::failed_sanity_check;
        }

        return driver::status::successful_operation;
    }

    auto get_dtb(invoke_data* request) -> driver::status
    {
        SPOOF_FUNC;

        dtb_invoke data = { 0 };

        if (!modules::safe_copy(&data, request->data, sizeof(dtb_invoke)))
            return driver::status::failed_sanity_check;

        if (!data.pid)
            return driver::status::failed_sanity_check;

        PEPROCESS process = nullptr;
        NTSTATUS result = imports(PsLookupProcessByProcessId)((HANDLE)data.pid, &process);

        if (!NT_SUCCESS(result) || !process)
        {
            print_dbg(_(" [dtb] -> PsLookupProcessByProcessId failed: 0x%x\n"), result);
            return driver::status::failed_sanity_check;
        }

        void* base_address = imports(PsGetProcessSectionBaseAddress)(process);
        if (!base_address)
        {
            imports(ObfDereferenceObject)(process);
            print_dbg(_(" [dtb] -> PsGetProcessSectionBaseAddress failed\n"));
            return driver::status::failed_sanity_check;
        }

        uintptr_t dtb = dirbase_from_base_address(base_address);

        imports(ObfDereferenceObject)(process);

        if (!dtb)
        {
            print_dbg(_(" [dtb] -> Failed to resolve DTB for PID %d\n"), data.pid);
            return driver::status::failed_sanity_check;
        }

        reinterpret_cast<dtb_invoke*>(request->data)->dtb = dtb;
        print_dbg(_(" [dtb] -> Resolved DTB: 0x%llx for PID %d\n"), dtb, data.pid);

        return driver::status::successful_operation;
    }

    _declspec(noinline) driver::status read_memory(invoke_data* request)
    {
        SPOOF_FUNC;
        read_invoke data = { 0 };

        if (!modules::safe_copy(&data, request->data, sizeof(read_invoke))) {
            return driver::status::failed_sanity_check;
        }

        if (!data.address || !data.pid || !data.buffer || !data.size || data.address >= 0x7FFFFFFFFFFF) {
            return driver::status::failed_sanity_check;
        }

        PEPROCESS process = 0;
        if (!NT_SUCCESS(imports(PsLookupProcessByProcessId)((HANDLE)data.pid, &process))) {
            return driver::status::failed_sanity_check;
        }

        uintptr_t process_dtb = data.dtb;
        if (!process_dtb) {
            process_dtb = *(uintptr_t*)((uintptr_t)process + 0x28);
            if (!process_dtb) {
                process_dtb = *(uintptr_t*)((uintptr_t)process + 0x388);
                if (!process_dtb) {
                    imports(ObfDereferenceObject)(process);
                    print_dbg(_(" [read] -> Failed to get DTB\n"));
                    return driver::status::failed_sanity_check;
                }
            }
        }

        PVOID kernel_buffer = imports(ExAllocatePool)(NonPagedPool, data.size);
        if (!kernel_buffer) {
            imports(ObfDereferenceObject)(process);
            print_dbg(_(" [read] -> Failed to allocate kernel buffer\n"));
            return driver::status::failed_sanity_check;
        }

        SIZE_T total_read = 0;
        SIZE_T remaining = data.size;
        ULONG64 current_address = data.address;
        NTSTATUS final_status = STATUS_SUCCESS;

        while (remaining > 0)
        {
            INT64 physical_address = translate_linear(process_dtb, current_address);
            if (!physical_address) {
                print_dbg(_(" [read] -> Failed to translate address 0x%llx\n"), current_address);
                final_status = STATUS_UNSUCCESSFUL;
                break;
            }

            ULONG64 page_offset = physical_address & 0xFFF;
            SIZE_T chunk_size = find_min(PAGE_SIZE - page_offset, remaining);

            size_t bytes_read = 0;
            NTSTATUS status = read_physical(
                physical_address,
                (PVOID)((ULONG64)kernel_buffer + total_read),
                chunk_size,
                &bytes_read
            );

            if (!NT_SUCCESS(status) || bytes_read != chunk_size) {
                print_dbg(_(" [read] -> Failed to read physical memory at 0x%llx, status: 0x%x\n"),
                    physical_address, status);
                final_status = STATUS_UNSUCCESSFUL;
                break;
            }

            total_read += chunk_size;
            remaining -= chunk_size;
            current_address += chunk_size;
        }

        if (NT_SUCCESS(final_status) && total_read == data.size) {
            if (!modules::safe_copy(data.buffer, kernel_buffer, data.size)) {
                print_dbg(_(" [read] -> Failed to copy to usermode buffer\n"));
                final_status = STATUS_UNSUCCESSFUL;
            }
        }

        imports(ExFreePool)(kernel_buffer);
        imports(ObfDereferenceObject)(process);

        if (!NT_SUCCESS(final_status)) {
            return driver::status::failed_sanity_check;
        }
        return driver::status::successful_operation;
    }
}