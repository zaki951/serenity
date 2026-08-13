/*
 * Copyright (c) 2018-2020, Andreas Kling <kling@serenityos.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <Kernel/API/MajorNumberAllocation.h>
#include <Kernel/Devices/Device.h>
#include <Kernel/Devices/Generic/RandomDevice.h>
#include <Kernel/Sections.h>
#include <Kernel/Security/Random.h>

namespace Kernel {

UNMAP_AFTER_INIT NonnullRefPtr<RandomDevice> RandomDevice::must_create()
{
    return MUST(Device::try_create_device<RandomDevice>());
}

UNMAP_AFTER_INIT RandomDevice::RandomDevice()
    : CharacterDevice(MajorAllocation::CharacterDeviceFamily::Generic, 8)
{
}

UNMAP_AFTER_INIT RandomDevice::~RandomDevice() = default;

bool RandomDevice::can_read(OpenFileDescription const&, u64) const
{
    return true;
}

ErrorOr<size_t> RandomDevice::read(OpenFileDescription&, u64, UserOrKernelBuffer& buffer, size_t size)
{
    return buffer.write_buffered<256>(size, [&](Bytes bytes) {
        get_good_random_bytes(bytes);
        return bytes.size();
    });
}

ErrorOr<size_t> RandomDevice::write(OpenFileDescription&, u64, UserOrKernelBuffer const& buffer, size_t size)
{
    return TRY(write_pool(buffer, size));
}

ErrorOr<size_t> RandomDevice::write_pool(UserOrKernelBuffer const& buffer, size_t size)
{
    return buffer.read_buffered<256>(size, [&](ReadonlyBytes bytes) {
        size_t i = 0;
        while (i + sizeof(u32) <= bytes.size()) {
            u32 word;
            memcpy(&word, bytes.data() + i, sizeof(u32));
            add_entropy_word(word);
            i += sizeof(u32);
        }
        if (bytes.size() - i > 0) {
            u32 word = 0;
            memcpy(&word, bytes.data() + i, bytes.size() - i);
            add_entropy_word(word);
        }
        return bytes.size();
    });
}

void RandomDevice::add_entropy_word(u32 word)
{
#if ARCH(X86_64)
    word ^= Kernel::read_rdrand();
#endif
    m_entropy_source.add_random_event(word);
}
}
