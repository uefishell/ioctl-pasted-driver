#ifndef ENTRYPOINT_CPP
#define ENTRYPOINT_CPP
#define debug false

#include <ntifs.h>
#include <windef.h>
#include <cstdint>
#include <intrin.h>
#include <ntimage.h>

#include "kernel/xor.h"
#include "kernel/structures.hpp"
#include "driver/imports.h"

#include "driver/communication/interface.h"

#include "driver/modules.h"
#include "kernel/utils.h"
#include "kernel/cr3.h"
#include "kernel/traces.h"

#include "requests/modulebase.cpp"
#include "requests/readmemory.cpp"
#include "requests/writememory.cpp"
#include <ntddmou.h>

POBJECT_TYPE* g_IoDriverObjectType = nullptr;

UNICODE_STRING g_device_name = { 0 };
UNICODE_STRING g_dos_device_name = { 0 };

namespace request
{
    auto hide_process(invoke_data* request) -> driver::status
    {
        SPOOF_FUNC;
        hide_process_invoke data = { 0 };

        if (!modules::safe_copy(&data, request->data, sizeof(hide_process_invoke)))
            return driver::status::failed_sanity_check;

        if (!data.process_id)
            return driver::status::failed_sanity_check;

        PEPROCESS proc = nullptr;
        NTSTATUS result = imports(PsLookupProcessByProcessId)((HANDLE)data.process_id, &proc);

        if (!NT_SUCCESS(result) || !proc)
        {
            print_dbg(_(" [hide_process] -> PsLookupProcessByProcessId failed: 0x%x\n"), result);
            return driver::status::failed_sanity_check;
        }

        PLIST_ENTRY activeProcessLinks = (PLIST_ENTRY)((CHAR*)proc + 0x448);

        if (!activeProcessLinks || !activeProcessLinks->Flink || !activeProcessLinks->Blink)
        {
            imports(ObfDereferenceObject)(proc);
            print_dbg(_(" [hide_process] -> Invalid process links\n"));
            return driver::status::failed_sanity_check;
        }

        activeProcessLinks->Blink->Flink = activeProcessLinks->Flink;
        activeProcessLinks->Flink->Blink = activeProcessLinks->Blink;

        char* imageFileName = (char*)((CHAR*)proc + 0x5a8);
        if (imageFileName)
        {
            for (int i = 0; i < 15; i++)
            {
                imageFileName[i] = 0;
            }
        }

        imports(ObfDereferenceObject)(proc);
        print_dbg(_(" [hide_process] -> Process hidden successfully: PID %d\n"), data.process_id);

        return driver::status::successful_operation;
    }
}

#include "driver/invoked.h"
#include "kernel/callstack.h"

#pragma comment(linker, "/ENTRY:driver_entry")

NTSTATUS DriverInitialize(PDRIVER_OBJECT driver_obj, PUNICODE_STRING registry_path);

void DriverUnload(PDRIVER_OBJECT drv_obj)
{
    UNREFERENCED_PARAMETER(drv_obj);

    print_dbg(_(" [driver] -> Unloading driver...\n"));

    if (g_dos_device_name.Buffer)
    {
        NTSTATUS status = imports(IoDeleteSymbolicLink)(&g_dos_device_name);
        if (NT_SUCCESS(status))
        {
            print_dbg(_(" [driver] -> Symbolic link deleted\n"));
        }
        else
        {
            print_dbg(_(" [driver] -> Failed to delete symbolic link: 0x%x\n"), status);
        }

        imports(ExFreePool)(g_dos_device_name.Buffer);
        g_dos_device_name.Buffer = nullptr;
    }

    if (drv_obj->DeviceObject)
    {
        imports(IoDeleteDevice)(drv_obj->DeviceObject);
        print_dbg(_(" [driver] -> Device deleted\n"));
    }

    if (g_device_name.Buffer)
    {
        imports(ExFreePool)(g_device_name.Buffer);
        g_device_name.Buffer = nullptr;
    }

    print_dbg(_(" [driver] -> Driver unloaded successfully\n"));
}

_declspec(noinline) auto initialize_ioctl() -> driver::status
{
    if (!globals::io_create_driver)
    {
        print_dbg(_(" [sanity] -> invalid io_create_driver global\n"));
        return driver::status::failed_sanity_check;
    }

    const auto result = globals::io_create_driver(
        nullptr,
        &DriverInitialize
    );

    if (!NT_SUCCESS(result))
    {
        print_dbg(_(" [sanity] -> failed to create driver: 0x%x\n"), result);
        return driver::status::failed_sanity_check;
    }

    return driver::status::successful_operation;
}

NTSTATUS DriverInitialize(PDRIVER_OBJECT driver_obj, PUNICODE_STRING registry_path)
{
    UNREFERENCED_PARAMETER(registry_path);
    if (!driver_obj)
    {
        return STATUS_INVALID_PARAMETER;
    }

    g_device_name = concatenate_strings(L"\\Device\\", _(DEVICE_NAME));
    g_dos_device_name = concatenate_strings(L"\\??\\", _(DOS_NAME));

    PDEVICE_OBJECT device_obj = nullptr;
    NTSTATUS status = imports(IoCreateDevice)(
        driver_obj,
        0,
        &g_device_name,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &device_obj
        );

    if (!NT_SUCCESS(status))
    {
        print_dbg(_(" [driver] -> failed to create device: 0x%x\n"), status);
        if (g_device_name.Buffer)
            imports(ExFreePool)(g_device_name.Buffer);
        if (g_dos_device_name.Buffer)
            imports(ExFreePool)(g_dos_device_name.Buffer);
        return status;
    }

    SetFlag(driver_obj->Flags, DO_BUFFERED_IO);
    driver_obj->MajorFunction[IRP_MJ_CREATE] = reinterpret_cast<PDRIVER_DISPATCH>(&CheaX::io_close);
    driver_obj->MajorFunction[IRP_MJ_CLOSE] = reinterpret_cast<PDRIVER_DISPATCH>(&CheaX::io_close);
    driver_obj->MajorFunction[IRP_MJ_DEVICE_CONTROL] = reinterpret_cast<PDRIVER_DISPATCH>(&CheaX::io_dispatch);

    driver_obj->DriverUnload = &DriverUnload;

    ClearFlag(device_obj->Flags, DO_DIRECT_IO);
    ClearFlag(device_obj->Flags, DO_DEVICE_INITIALIZING);

    status = imports(IoCreateSymbolicLink)(&g_dos_device_name, &g_device_name);
    if (!NT_SUCCESS(status))
    {
        print_dbg(_(" [driver] -> failed to create symbolic link: 0x%x\n"), status);
        imports(IoDeleteDevice)(device_obj);
        if (g_device_name.Buffer)
            imports(ExFreePool)(g_device_name.Buffer);
        if (g_dos_device_name.Buffer)
            imports(ExFreePool)(g_dos_device_name.Buffer);
        return status;
    }

    print_dbg(_(" [driver] -> device initialized successfully.\n"));
    return STATUS_SUCCESS;
}

extern "C" NTSTATUS driver_entry(PDRIVER_OBJECT driver_obj, PUNICODE_STRING registry_path)
{
    UNREFERENCED_PARAMETER(registry_path);
    UNREFERENCED_PARAMETER(driver_obj);

    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_UNSUCCESSFUL;

    globals::ntos_image_base = modules::get_ntos_base_address();
    if (!globals::ntos_image_base)
    {
        return STATUS_UNSUCCESSFUL;
    }

    //traces::clean_traces(L"driver.sys", 0);

    auto io_create_driver_t = reinterpret_cast<void*>(
        modules::get_kernel_export(globals::ntos_image_base, _("IoCreateDriver"))
        );

    if (!io_create_driver_t)
    {
        return STATUS_UNSUCCESSFUL;
    }

    *reinterpret_cast<void**>(&globals::io_create_driver) = io_create_driver_t;

    if (initialize_ioctl() != driver::status::successful_operation)
    {
        return STATUS_UNSUCCESSFUL;
    }

    return STATUS_SUCCESS;
}
#endif