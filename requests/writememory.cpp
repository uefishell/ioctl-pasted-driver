#pragma once
#include <ntifs.h>
#include "../driver/communication/interface.h"

namespace request
{
    auto write_physical(
        PVOID target_address,
        PVOID buffer,
        SIZE_T size,
        SIZE_T* bytes_written) -> NTSTATUS
    {
        SPOOF_FUNC;
        if (!target_address)
            return STATUS_UNSUCCESSFUL;

        PHYSICAL_ADDRESS physical_address = { 0 };
        physical_address.QuadPart = LONGLONG(target_address);

        PVOID mapped_memory = imports(MmMapIoSpaceEx)(physical_address, size, PAGE_READWRITE);
        if (!mapped_memory)
        return STATUS_UNSUCCESSFUL;

        custom_Memcpy(mapped_memory, buffer, size);
        *bytes_written = size;

        imports(MmUnmapIoSpace)(mapped_memory, size);

        return STATUS_SUCCESS;
    }

    _declspec(noinline) NTSTATUS write_memory(invoke_data* request)
    {
        SPOOF_FUNC;
        write_invoke data = { 0 };

        if (!modules::safe_copy(&data, request->data, sizeof(write_invoke)))
        return driver::status::failed_sanity_check;

        if (!data.address || !data.pid || !data.buffer || !data.size || data.address >= 0x7FFFFFFFFFFF)
        return driver::status::failed_sanity_check;

        PEPROCESS process = 0;
        if (!NT_SUCCESS(imports(PsLookupProcessByProcessId)((HANDLE)data.pid, &process)))
        return driver::status::failed_sanity_check;

        uintptr_t process_dtb = data.directory_table;
        if (!process_dtb) {
            process_dtb = *(uintptr_t*)((uintptr_t)process + 0x28);
            if (!process_dtb) {
                process_dtb = *(uintptr_t*)((uintptr_t)process + 0x388);
                if (!process_dtb) {
                    imports(ObfDereferenceObject)(process);
                    return driver::status::failed_sanity_check;
                }
            }
        }

        PVOID kernel_buffer = imports(ExAllocatePool)(NonPagedPool, data.size);
        if (!kernel_buffer) {
        imports(ObfDereferenceObject)(process);
        return driver::status::failed_sanity_check;
        }

        if (!modules::safe_copy(kernel_buffer, data.buffer, data.size)) {
        imports(ExFreePool)(kernel_buffer);
        imports(ObfDereferenceObject)(process);
        return driver::status::failed_sanity_check;
        }

        SIZE_T total_written = 0;
        SIZE_T remaining = data.size;
        ULONG64 current_address = data.address;

        while (remaining > 0)
        {
            INT64 physical_address = translate_linear(process_dtb, current_address);
            if (!physical_address) {
            imports(ExFreePool)(kernel_buffer);
            imports(ObfDereferenceObject)(process);
            return driver::status::failed_sanity_check;
            }

            ULONG64 page_offset = physical_address & 0xFFF;
            SIZE_T chunk_size = find_min(PAGE_SIZE - page_offset, remaining);

            SIZE_T bytes_written = 0;
            NTSTATUS status = write_physical(
            PVOID(physical_address),
            (PVOID)((ULONG64)kernel_buffer + total_written),
            chunk_size,
            &bytes_written
            );

            if (!NT_SUCCESS(status) || bytes_written != chunk_size) {
                imports(ExFreePool)(kernel_buffer);
                imports(ObfDereferenceObject)(process);
                return driver::status::failed_sanity_check;
            }

            total_written += chunk_size;
            remaining -= chunk_size;
            current_address += chunk_size;
        }

        imports(ExFreePool)(kernel_buffer);
        imports(ObfDereferenceObject)(process);

        return driver::status::successful_operation;
    }
}