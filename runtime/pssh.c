#include "vine_internal.h"
#include <string.h>

static const uint8_t k_widevine_sysid[16] = {
    0xed, 0xef, 0x8b, 0xa9, 0x79, 0xd6, 0x4a, 0xce,
    0xa3, 0xc8, 0x27, 0xdc, 0xd5, 0x1d, 0x21, 0xed
};

static void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

int vine_pssh_build(const uint8_t kid[16],
                    const uint8_t *extra,
                    size_t extra_len,
                    uint8_t *out,
                    size_t out_cap,
                    size_t *out_len)
{
    if (!kid || !out_len)
        return VINE_ERR_INVALID;
    /* Version-1 PSSH box:
     * 4 (size) + 4 ('pssh') + 4 (version=1, flags=0) + 16 (system_id)
     * + 4 (kid_count=1) + 16 (kid) + 4 (data_size) + 20 (proto) + extra_len
     */
    size_t data_len = 20 + (extra ? extra_len : 0);
    size_t total = 8 + 4 + 16 + 4 + 16 + 4 + data_len;
    *out_len = total;
    if (!out || out_cap < total)
        return VINE_ERR_INVALID;

    uint8_t *p = out;
    wr_be32(p, (uint32_t)total); p += 4;
    memcpy(p, "pssh", 4); p += 4;
    wr_be32(p, 0x01000000u); p += 4; /* version=1, flags=0 */
    memcpy(p, k_widevine_sysid, 16); p += 16;
    wr_be32(p, 1u); p += 4;
    memcpy(p, kid, 16); p += 16;
    wr_be32(p, (uint32_t)data_len); p += 4;
    p[0] = 0x08; p[1] = 0x01; p[2] = 0x12; p[3] = 0x10; p += 4;
    memcpy(p, kid, 16); p += 16;
    if (extra && extra_len)
        memcpy(p, extra, extra_len);
    return VINE_OK;
}

static size_t parse_proto_kids(const uint8_t *data, size_t len,
                               uint8_t (*out_kids)[16], size_t max_kids)
{
    size_t pos = 0, count = 0;
    while (pos < len) {
        uint64_t tag = 0;
        int shift = 0;
        while (pos < len && shift < 64) {
            uint8_t b = data[pos++];
            tag |= (uint64_t)(b & 0x7f) << shift;
            if (!(b & 0x80))
                break;
            shift += 7;
        }
        uint32_t field = (uint32_t)(tag >> 3);
        uint32_t wire = (uint32_t)(tag & 7);
        if (wire == 0) {
            while (pos < len && (data[pos++] & 0x80))
                ;
        } else if (wire == 2) {
            uint64_t flen = 0;
            shift = 0;
            while (pos < len && shift < 64) {
                uint8_t b = data[pos++];
                flen |= (uint64_t)(b & 0x7f) << shift;
                if (!(b & 0x80))
                    break;
                shift += 7;
            }
            if (flen > len - pos)
                break;
            if (field == 2 && flen == 16) {
                int dup = 0;
                for (size_t i = 0; i < count; i++) {
                    if (memcmp(out_kids[i], data + pos, 16) == 0) {
                        dup = 1;
                        break;
                    }
                }
                if (!dup && count < max_kids) {
                    memcpy(out_kids[count], data + pos, 16);
                    count++;
                }
            }
            pos += (size_t)flen;
        } else if (wire == 1) {
            if (len - pos < 8) break;
            pos += 8;
        } else if (wire == 5) {
            if (len - pos < 4) break;
            pos += 4;
        } else {
            break;
        }
    }
    return count;
}

int vine_pssh_parse_kids(const uint8_t *pssh,
                         size_t pssh_len,
                         uint8_t (*out_kids)[16],
                         size_t max_kids,
                         size_t *out_count)
{
    if (!pssh || pssh_len < 32 || !out_count)
        return VINE_ERR_INVALID;
    uint32_t box_size = rd_be32(pssh);
    if (memcmp(pssh + 4, "pssh", 4) != 0 || box_size < 32 || box_size > pssh_len)
        return VINE_ERR_INVALID;

    uint8_t version = pssh[8];
    size_t pos = 28; /* 8 (hdr) + 4 (ver+flags) + 16 (sysid) */
    size_t count = 0;

    if (version > 0) {
        if (pos + 4 > box_size)
            return VINE_ERR_INVALID;
        uint32_t nkids = rd_be32(pssh + pos);
        pos += 4;
        for (uint32_t i = 0; i < nkids && pos + 16 <= box_size; i++) {
            if (out_kids && count < max_kids)
                memcpy(out_kids[count], pssh + pos, 16);
            count++;
            pos += 16;
        }
    }
    if (count == 0 && pos + 4 <= box_size) {
        uint32_t dlen = rd_be32(pssh + pos);
        pos += 4;
        if (dlen <= box_size - pos && out_kids && max_kids > 0)
            count = parse_proto_kids(pssh + pos, dlen, out_kids, max_kids);
    }
    *out_count = count;
    return VINE_OK;
}
