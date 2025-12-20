# parser.py
#
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2025-2026 Zeepunt

import base64
import bitstruct
import logging
import json
import math
from enum import IntEnum
from Crypto.Hash import CMAC
from Crypto.Cipher import AES

class LoRaWANFrameType(IntEnum):
    FTYPE_JOIN_REQUEST = 0b000
    FTYPE_JOIN_ACCEPT = 0b001
    FTYPE_UNCONFIRMED_DATA_UP = 0b010
    FTYPE_UNCONFIRMED_DATA_DOWN = 0b011
    FTYPE_CONFIRMED_DATA_UP = 0b100
    FTYPE_CONFIRMED_DATA_DOWN = 0b101
    FTYPE_RFU = 0b110
    FTYPE_PROPRIETARY = 0b111

    @property
    def description(self):
        descriptions = {
            self.FTYPE_JOIN_REQUEST: "Join Request",
            self.FTYPE_JOIN_ACCEPT: "Join Accept",
            self.FTYPE_UNCONFIRMED_DATA_UP: "Unconfirmed Data Uplink",
            self.FTYPE_UNCONFIRMED_DATA_DOWN: "Unconfirmed Data Downlink",
            self.FTYPE_CONFIRMED_DATA_UP: "Confirmed Data Uplink",
            self.FTYPE_CONFIRMED_DATA_DOWN: "Confirmed Data Downlink",
            self.FTYPE_RFU: "Reserved for Future Use",
            self.FTYPE_PROPRIETARY: "Proprietary"
        }
        return descriptions.get(self, "Unknown")

    @classmethod
    def from_description(cls, desc: str):
        for member in cls:
            if member.description == desc:
                return member
        raise ValueError(f"No matching frame type for description: {desc}")

class LoRaWANFrameVersion(IntEnum):
    LORAWAN_R1 = 0b00

    @property
    def description(self):
        descriptions = {
            self.LORAWAN_R1: "LoRaWAN R1"
        }
        return descriptions.get(self, "Unknown")

class LoRaWANMACCommand_ED(IntEnum):
    MAC_LINK_CHECK_REQ = 0x02
    MAC_LINK_ADR_ANS = 0x03
    MAC_DUTY_CYCLE_ANS = 0x04
    MAC_RX_PARAM_SETUP_ANS = 0x05
    MAC_DEV_STATUS_ANS = 0x06
    MAC_NEW_CHANNEL_ANS = 0x07
    MAC_RX_TIMING_SETUP_ANS = 0x08
    MAC_TX_PARAM_SETUP_ANS = 0x09
    MAC_DL_CHANNEL_ANS = 0x0A
    MAC_DEVICE_TIME_REQ = 0x0D

    @property
    def description(self):
        descriptions = {
            self.MAC_LINK_CHECK_REQ: "LinkCheckReq",
            self.MAC_LINK_ADR_ANS: "LinkADRAns",
            self.MAC_DUTY_CYCLE_ANS: "DutyCycleAns",
            self.MAC_RX_PARAM_SETUP_ANS: "RXParamSetupAns",
            self.MAC_DEV_STATUS_ANS: "DevStatusAns",
            self.MAC_NEW_CHANNEL_ANS: "NewChannelAns",
            self.MAC_RX_TIMING_SETUP_ANS: "RXTimingSetupAns",
            self.MAC_TX_PARAM_SETUP_ANS: "TxParamSetupAns",
            self.MAC_DL_CHANNEL_ANS: "DLChannelAns",
            self.MAC_DEVICE_TIME_REQ: "DeviceTimeReq"
        }
        return descriptions.get(self, "Unknown")

class LoRaWANMacCommand_NS(IntEnum):
    MAC_LINK_CHECK_ANS = 0x02
    MAC_LINK_ADR_REQ = 0x03
    MAC_DUTY_CYCLE_REQ = 0x04
    MAC_RX_PARAM_SETUP_REQ = 0x05
    MAC_DEV_STATUS_REQ = 0x06
    MAC_NEW_CHANNEL_REQ = 0x07
    MAC_RX_TIMING_SETUP_REQ = 0x08
    MAC_TX_PARAM_SETUP_REQ = 0x09
    MAC_DL_CHANNEL_REQ = 0x0A
    MAC_DEVICE_TIME_ANS = 0x0D

    @property
    def description(self):
        descriptions = {
            self.MAC_LINK_CHECK_ANS: "LinkCheckAns",
            self.MAC_LINK_ADR_REQ: "LinkADRReq",
            self.MAC_DUTY_CYCLE_REQ: "DutyCycleReq",
            self.MAC_RX_PARAM_SETUP_REQ: "RXParamSetupReq",
            self.MAC_DEV_STATUS_REQ: "DevStatusReq",
            self.MAC_NEW_CHANNEL_REQ: "NewChannelReq",
            self.MAC_RX_TIMING_SETUP_REQ: "RXTimingSetupReq",
            self.MAC_TX_PARAM_SETUP_REQ: "TxParamSetupReq",
            self.MAC_DL_CHANNEL_REQ: "DLChannelReq",
            self.MAC_DEVICE_TIME_ANS: "DeviceTimeAns"
        }
        return descriptions.get(self, "Unknown")


logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger("LoRaWANParser")

g_app_key  = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
# g_app_skey = bytes()
# g_nwk_skey = bytes()
g_app_skey = bytes.fromhex("F0A1377C0A34A08B2E289F56FFC51868")
g_nwk_skey = bytes.fromhex("010D0D7430B335A40E8D5D73CF9F4134")

g_dev_nonce = -1

def mhdr_parser(packet: bytes):
    if len(packet) < 1:
        raise ValueError("Invalid MHDR")

    # MHDR format
    #
    # Bits    3      3      2
    #     +-------+-----+-------+
    #     | FType | RFU | Major |
    #     +-------+-----+-------+
    ftype, rfu, major = bitstruct.unpack("u3u3u2", packet)

    logger.debug(f"MHDR: FType={ftype}, RFU={rfu}, Major={major}")

    result = {
        'Ftype': LoRaWANFrameType(ftype).description,
        'RFU': rfu,
        'Major': LoRaWANFrameVersion(major).description
    }

    return result

def join_request_parser(packet: bytes):
    if len(packet) < 18:
        raise ValueError("Invalid Join Request")

    # JoinRequst payload format
    #
    # Bytes     8         8        2
    #      +---------+--------+----------+
    #      | JoinEUI | DevEUI | DevNonce |
    #      +---------+--------+----------+
    join_eui, dev_eui, dev_nonce = bitstruct.unpack("u64u64u16", packet)

    join_eui = int.from_bytes(join_eui.to_bytes(8, 'big'), 'little')
    dev_eui = int.from_bytes(dev_eui.to_bytes(8, 'big'), 'little')
    dev_nonce = int.from_bytes(dev_nonce.to_bytes(2, 'big'), 'little')

    global g_dev_nonce
    g_dev_nonce = dev_nonce

    logger.debug(f"JoinEUI: 0x{join_eui:016X}, DevEUI: 0x{dev_eui:016X}, DevNonce: 0x{dev_nonce:04X}")

    result = {
        'JoinEUI': f"0x{join_eui:016X}",
        'DevEUI': f"0x{dev_eui:016X}",
        'DevNonce': f"0x{dev_nonce:04X}"
    }

    return result

def join_accept_parser(packet: bytes):
    if len(packet) < 12:
        raise ValueError("Invalid Join Accept")

    # JoinAccept payload format
    #
    # Bytes      3         3        4          1           1       (16)
    #      +-----------+-------+---------+------------+---------+--------+
    #      | JoinNonce | NetID | DevAddr | DLSettings | RXDelay | CFList |
    #      +-----------+-------+---------+------------+---------+--------+
    join_nonce, net_id, dev_addr, dl_settings, rx_delay = bitstruct.unpack("u24u24u32u8u8", packet)

    join_nonce = int.from_bytes(join_nonce.to_bytes(3, 'big'), 'little')
    net_id = int.from_bytes(net_id.to_bytes(3, 'big'), 'little')
    dev_addr = int.from_bytes(dev_addr.to_bytes(4, 'big'), 'little')

    logger.debug(f"JoinNonce: 0x{join_nonce:06X}, NetID: 0x{net_id:06X}, DevAddr: 0x{dev_addr:08X}, DLSettings: 0x{dl_settings:02X}, RXDelay: 0x{rx_delay:02X}")

    # NwkSKey = aes128_encrypt(AppKey, 0x01 | JoinNonce | NetID | DevNonce | pad16)
    # AppSKey = aes128_encrypt(AppKey, 0x02 | JoinNonce | NetID | DevNonce | pad16)
    if g_dev_nonce >= 0:
        logger.debug(f"DevNonce: 0x{g_dev_nonce:04X}")

        nwk_skey_input = bytearray(16)
        app_skey_input = bytearray(16)

        nwk_skey_input[0] = 0x02
        app_skey_input[0] = 0x01

        nwk_skey_input[1] = app_skey_input[1] = join_nonce & 0xFF
        nwk_skey_input[2] = app_skey_input[2] = (join_nonce >> 8) & 0xFF
        nwk_skey_input[3] = app_skey_input[3] = (join_nonce >> 16) & 0xFF
        nwk_skey_input[4] = app_skey_input[4] = net_id & 0xFF
        nwk_skey_input[5] = app_skey_input[5] = (net_id >> 8) & 0xFF
        nwk_skey_input[6] = app_skey_input[6] = (net_id >> 16) & 0xFF
        nwk_skey_input[7] = app_skey_input[7] = g_dev_nonce & 0xFF
        nwk_skey_input[8] = app_skey_input[8] = (g_dev_nonce >> 8) & 0xFF

        global g_nwk_skey
        global g_app_skey
        g_nwk_skey = AES.new(g_app_key, AES.MODE_ECB).encrypt(nwk_skey_input)
        g_app_skey = AES.new(g_app_key, AES.MODE_ECB).encrypt(app_skey_input)

        logger.debug(f"NwkSKey: {g_app_skey.hex()}")
        logger.debug(f"AppSKey: {g_nwk_skey.hex()}")
    else:
        logger.warning(f"Unknown DevNonce: {g_dev_nonce}")

    # DLSettings format
    #
    # Bits   1         3             4
    #     +-----+-------------+-------------+
    #     | RFU | RX1DROffset | RX2DataRate |
    #     +-----+-------------+-------------+
    rfu, rx1_dr_offset, rx2_data_rate = bitstruct.unpack("u1u3u4", dl_settings.to_bytes(1, 'big'))
    logger.debug(f"DLSettings: RFU={rfu}, RX1DROffset={rx1_dr_offset}, RX2DataRate={rx2_data_rate}")

    result = {
        'JoinNonce': f"0x{join_nonce:06X}",
        'NetID': f"0x{net_id:06X}",
        'DevAddr': f"0x{dev_addr:08X}",
        'DLSettings': {
            'RFU': f"{rfu}",
            'RX1DROffset': f"{rx1_dr_offset}",
            'RX2DataRate': f"{rx2_data_rate}"
        },
        'RXDelay': f"{rx_delay}",
    }

    # CFList format 1
    #
    # Bytes      3             3               3               3               3              1
    #      +-----------+---------------+---------------+---------------+----------------+------------+
    #      | Freq Ch N | Freq Ch N + 1 | Freq Ch N + 2 | Freq Ch N + 3 |  Freq Ch N + 4 | CFListType |
    #      +-----------+---------------+---------------+---------------+----------------+------------+
    #
    # CFList format 2
    #
    # Bytes        2              2              2              2              2              2         3         1
    #      +--------------+--------------+--------------+--------------+--------------+--------------+-----+------------+
    #      | ChMask Grp 0 | ChMask Grp 1 | ChMask Grp 2 | ChMask Grp 3 | ChMask Grp 4 | ChMask Grp 5 | RFU | CFListType |
    #      +--------------+--------------+--------------+--------------+--------------+--------------+-----+------------+
    cf_list_len = len(packet) - 12 - 4
    logger.debug(f"CFList length: {cf_list_len}")
    if cf_list_len == 16:
        _, cf_list_type = bitstruct.unpack("u120u8", packet[12:])
        logger.debug(f"CFList: Type={cf_list_type}")

        result['CFList'] = {
            'CFListType': f"{cf_list_type}"
        }

        if cf_list_type == 0:
            freq_ch, freq_ch_1, freq_ch_2, freq_ch_3, freq_ch_4 = bitstruct.unpack("u24u24u24u24u24", packet[12:])
            result['CFList'].update({
                'FreqCh0': f"0x{freq_ch:06X}",
                'FreqCh1': f"0x{freq_ch_1:06X}",
                'FreqCh2': f"0x{freq_ch_2:06X}",
                'FreqCh3': f"0x{freq_ch_3:06X}",
                'FreqCh4': f"0x{freq_ch_4:06X}"
            })
        elif cf_list_type == 1:
            ch_mask_0, ch_mask_1, ch_mask_2, ch_mask_3, ch_mask_4, ch_mask_5, _ = bitstruct.unpack("u16u16u16u16u16u16u24", packet[12:])
            result['CFList'].update({
                'ChMask5': f"0x{ch_mask_5:04X}",
                'ChMask4': f"0x{ch_mask_4:04X}",
                'ChMask3': f"0x{ch_mask_3:04X}",
                'ChMask2': f"0x{ch_mask_2:04X}",
                'ChMask1': f"0x{ch_mask_1:04X}",
                'ChMask0': f"0x{ch_mask_0:04X}",
            })
        else:
            pass

    return result

def mac_command_parser(cmds: bytes, cmds_len: int, dir: int):
    mac_offset = 0
    result = {}

    while mac_offset < cmds_len:
        cur_cmd = cmds[mac_offset]
        mac_offset += 1
        if dir == 0:
            result.update({
                'MACCommand': {
                    "Name": f"{LoRaWANMACCommand_ED(cur_cmd).description}"
                }
            })
        elif dir == 1:
            result.update({
                'MACCommand': {
                    'Name': f"{LoRaWANMacCommand_NS(cur_cmd).description}"
                }
            })
            if cur_cmd == LoRaWANMacCommand_NS.MAC_LINK_ADR_REQ:
                # LinkADRReq
                # Bytes          1            2          1
                #      +------------------+--------+------------+
                #      | DataRate_TxPower | ChMask | Redundancy |
                #      +------------------+--------+------------+
                #
                # DataRate_TxPower
                # Bits      4         4
                #     +----------+---------+
                #     | DataRate | TxPower |
                #     +----------+---------+
                #
                # Redundancy
                # Bits   1        3           4
                #     +-----+------------+---------+
                #     | RFU | ChMaskCntl | NbTrans |
                #     +-----+------------+---------+
                data_rate_tx_power, ch_mask, redundancy = bitstruct.unpack("u8u16u8", cmds[mac_offset:])

                data_rate_tx_power = data_rate_tx_power.to_bytes(1, 'big')
                ch_mask = ch_mask.to_bytes(2, 'little')
                redundancy = redundancy.to_bytes(1, 'big')

                data_rate, tx_power = bitstruct.unpack("u4u4", data_rate_tx_power)
                rfu, ch_mask_cntl, nb_trans = bitstruct.unpack("u1u3u4", redundancy)
                result['MACCommand'].update({
                    'DataRate': f"{data_rate}",
                    'TxPower': f"{tx_power}",
                    'ChMask': f"0x{ch_mask.hex()}",  # Channel 15 - bit[15] ... Channel 0 - bit[0]
                    'ChMaskCntl': f"{ch_mask_cntl}", # 0: Channel 0-15 ... 3: Channel 48-63
                    'NbTrans': f"{nb_trans}"
                })
                mac_offset += 4
            else:
                pass
        else:
            raise ValueError("Invalid Direction")

    return result

def frm_payload_parser(payload: bytes, dev_addr: int, fport: int, fcnt: int, dir: int):
    # FPort = 0: NwkSKey
    # FPort = 1: AppSKey
    if fport == 0:
        key = g_nwk_skey
    else:
        key = g_app_skey

    payload_len = len(payload)

    # k = ceil(len(FRMPayload) / 16)
    k = math.ceil(payload_len / 16)
    logger.debug(f"Frame block number: {k}")

    s = bytearray()

    # A format
    # Bytes   1        4        1       4               4            1     1
    #      +------+----------+-----+---------+--------------------+------+---+
    #      | 0x01 | 4 x 0x00 | Dir | DevAddr | FCntUp or FCntDown | 0x00 | i |
    #      +------+----------+-----+---------+--------------------+------+---+
    #
    # i = 1 ... k
    for i in range(1, k + 1):
        a = bytearray(16)
        a[0] = 0x01
        a[5] = dir
        a[6] = dev_addr & 0xFF
        a[7] = (dev_addr >> 8) & 0xFF
        a[8] = (dev_addr >> 16) & 0xFF
        a[9] = (dev_addr >> 24) & 0xFF
        a[10] = fcnt & 0xFF
        a[11] = (fcnt >> 8) & 0xFF
        a[12] = (fcnt >> 16) & 0xFF
        a[13] = (fcnt >> 24) & 0xFF
        a[15] = i

        # S = aes128_encrypt(K, A)
        cipher = AES.new(key, AES.MODE_ECB)
        s_tmp = cipher.encrypt(bytes(a))
        s.extend(s_tmp)

    s = s[:payload_len]

    # FRMPayloadPad = (FRMPayload | pad16) xor S
    # data = FRMPayloadPad[0 ... len(FRMPayload) - 1] 
    payload_xor = bytearray()
    for i in range(payload_len):
        payload_xor.append(payload[i] ^ s[i])
    payload_xor = bytes(payload_xor)
    logger.debug(f"Xor Payload: {payload_xor.hex()}")

    result = {
        'Data': f"{payload_xor.hex()}"
    }
    return result
def mac_payload_parser(packet: bytes, frame_type: LoRaWANFrameType):
    # MACPayload format
    # +------+-------+------------+
    # | FHDR | FPort | FRMPayload |
    # +------+-------+------------+
    #
    # FHDR format
    # Bytes     4        1      2    (0..15)
    #      +---------+-------+------+-------+
    #      | DevAddr | FCtrl | FCnt | FOpts |
    #      +---------+-------+------+-------+
    dir = 0
    offset = 0

    dev_addr, fctrl, fcnt = bitstruct.unpack("u32u8u16", packet)
    offset += 7

    dev_addr = int.from_bytes(dev_addr.to_bytes(4, 'big'), 'little')
    fcnt = int.from_bytes(fcnt.to_bytes(2, 'big'), 'little')
    logger.debug(f"DevAddr: 0x{dev_addr:08X}, FCtrl: 0x{fctrl:02X}, FCnt: 0x{fcnt:04X}")

    result = {
        'DevAddr': f"0x{dev_addr:08X}",
        'FCnt': f"{fcnt}"
    }

    # DownLink FCtrl format
    # Bits   1     1     1       1          4
    #     +-----+-----+-----+----------+----------+
    #     | ADR | RFU | ACK | FPending | FOptsLen |
    #     +-----+-----+-----+----------+----------+
    #
    # UpLink FCtrl format
    # Bits   1        1        1      1         4
    #     +-----+-----------+-----+--------+----------+
    #     | ADR | ADRACKReq | ACK | ClassB | FOptsLen |
    #     +-----+-----------+-----+--------+----------+
    fopts_len = 0
    if frame_type in (LoRaWANFrameType.FTYPE_UNCONFIRMED_DATA_UP, LoRaWANFrameType.FTYPE_CONFIRMED_DATA_UP):
        adr, adk_ack_req, ack, class_b, fopts_len = bitstruct.unpack("u1u1u1u1u4", fctrl.to_bytes(1, 'big'))
        result['FCtrl'] = {
            'ADR': f"{adr}",
            'ADRACKReq': f"{adk_ack_req}",
            'ACK': f"{ack}",
            'ClassB': f"{class_b}",
            'FOptsLen': f"{fopts_len}"
        }
        dir = 0
    elif frame_type in (LoRaWANFrameType.FTYPE_UNCONFIRMED_DATA_DOWN, LoRaWANFrameType.FTYPE_CONFIRMED_DATA_DOWN):
        adr, rfu, ack, fpending, fopts_len = bitstruct.unpack("u1u1u1u1u4", fctrl.to_bytes(1, 'big'))
        logger.debug(f"FCtrl: ADR={adr}, RFU={rfu}, ACK={ack}, FPending={fpending}, FOptsLen={fopts_len}")
        result['FCtrl'] = {
            'ADR': f"{adr}",
            'RFU': f"{rfu}",
            'ACK': f"{ack}",
            'FPending': f"{fpending}",
            'FOptsLen': f"{fopts_len}"
        }
        dir = 1
    else:
        pass

    if int(fopts_len) > 0:
        result['FOpts'] = mac_command_parser(packet[offset:], int(fopts_len), dir)
        offset += int(fopts_len)

    # 如果只有 FHDR, len(packet) 大小为 7 (FOpts 不存在) 或 23 (FOpts 存在)
    # 如果存在数据, 同时会有 FPort 和 FRMPayload
    if len(packet) > offset:
        fport = bitstruct.unpack("u8", packet[offset:])
        logger.debug(f"FPort: {fport[0]}")
        result['FPort'] = f"{fport[0]}"
        offset += 1

        frm_payload = packet[offset:-4]
        logger.debug(f"FRMPayload: {frm_payload.hex()}")

        result['FRMPayload'] = {
            'EncryptedData': f"{frm_payload.hex()}",
            'Payload': frm_payload_parser(frm_payload, dev_addr, fport, fcnt, dir)
        }

    return result, dev_addr, fcnt, dir

def mic_calculator(packet: bytes, packet_len: int, key: bytes):
    """
    计算 LoRaWAN 的 MIC (Message Integrity Code)

    Args:
        packet (bytes): 数据包字节数据
        packet_len (int): 数据包长度
        key (bytes): 密钥

    Returns:
        MIC 值 (int)
    """
    # 1. JoinRequest
    #    1) CMAC = aes128_cmac(AppKey, MHDR | JoinEUI | DevEUI | DevNonce)
    #    2) MIC  = CMAC[0..3]
    #
    # 2. JoinAccept
    #    1) CMAC = aes128_cmac(AppKey, MHDR | JoinNonce | NetID | DevAddr | DLSettings | RXDelay | CFList)
    #    2) MIC  = CMAC[0..3]
    #
    # 3. Other
    #    1) msg = MHDR | FHDR | FPort | FRMPayload
    #    2) B0 = Bytes   1         4       1       4              4             1         1
    #                 +------+----------+-----+---------+--------------------+------+----------+
    #                 | 0x49 | 4 x 0x00 | Dir | DevAddr | FCntUp or FCntDown | 0x00 | len(msg) |
    #                 +------+----------+-----+---------+--------------------+------+----------+
    #       Dir: 0 for uplink, 1 for downlink                          
    #    3) CMAC = aes128_cmac(NwkSKey, B0 | msg)
    #    4) MIC  = CMAC[0..3]
    #
    data = packet[:packet_len]

    cobj = CMAC.new(key, ciphermod=AES)
    cobj.update(data)
    cmac = cobj.digest()

    mic = int.from_bytes(cmac[:4], 'little')
    return mic

def packet_parser(packet: bytes):
    """
    解析 LoRaWAN 数据包

    Args:
        packet (bytes): base64 解码后的字节数据
        app_key (bytes): 应用密钥

    Returns:
        解析结果 (dict)
    """
    result = {}

    result['MHDR'] = mhdr_parser(packet)

    if result['MHDR']['Ftype'] == LoRaWANFrameType.FTYPE_JOIN_REQUEST.description:
        result['JoinRequest'] = join_request_parser(packet[1:])

        new_packet = packet

        mic = mic_calculator(packet, len(packet) - 4, g_app_key)
    elif result['MHDR']['Ftype'] == LoRaWANFrameType.FTYPE_JOIN_ACCEPT.description:
        # src = aes128_decrypt(AppKey, JoinNonce | NetID | DevAddr | DLSettings | RXDelay | CFList | MIC)
        # dst = aes128_encrypt(AppKey, JoinNonce | NetID | DevAddr | DLSettings | RXDelay | CFList | MIC)
        decrypted_data = AES.new(g_app_key, AES.MODE_ECB).encrypt(packet[1:])
        logger.debug(f"decrypted data: {decrypted_data.hex()}")

        result['JoinAccept'] = join_accept_parser(decrypted_data)

        new_packet = packet[0:1] + decrypted_data
        logger.debug(f"new packet: {new_packet.hex()}")

        mic = mic_calculator(new_packet, len(new_packet) - 4, g_app_key)
    else:
        result['MACPayload'], dev_addr, fcnt, dir = mac_payload_parser(packet[1:], LoRaWANFrameType.from_description(result['MHDR']['Ftype']))

        b0 = bytearray(16)
        b0[0] = 0x49
        b0[5] = dir
        b0[6] = dev_addr & 0xFF
        b0[7] = (dev_addr >> 8) & 0xFF
        b0[8] = (dev_addr >> 16) & 0xFF
        b0[9] = (dev_addr >> 24) & 0xFF
        b0[10] = fcnt & 0xFF
        b0[11] = (fcnt >> 8) & 0xFF
        b0[12] = (fcnt >> 16) & 0xFF
        b0[13] = (fcnt >> 24) & 0xFF
        b0[15] = len(packet) - 4

        new_packet = b0 + packet
        mic = mic_calculator(new_packet, len(new_packet) - 4, g_nwk_skey)

    packet_mic = new_packet[-4:]
    packet_mic = int.from_bytes(packet_mic, 'little')

    logger.debug(f"calc MIC: 0x{mic:08X}, packet MIC: 0x{packet_mic:08X}")
    if mic != packet_mic:
        ValueError("MIC Verification Failed")
    result['MIC'] = f"0x{mic:08X}"

    return result

# AU915 测试数据
# 1. 密钥
#    AppKey : 2B7E151628AED2A6ABF7158809CF4F3C
#
# 2. 入网
#    JoinRequest : AAEBAQEBAQEBFk3KBRXhgACJLDxFgj4=
#    {
#        "mhdr": {
#            "mType": "JoinRequest",
#            "major": "LoRaWANR1"
#        },
#        "macPayload": {
#            "joinEUI": "0101010101010101",
#            "devEUI": "0080e11505ca4d16",
#            "devNonce": 11401
#        },
#        "mic": "3c45823e"
#    }
#
#    JoinAccept : IHHcPWi/QSboqxBo9LXPZ4b9SMQcHsrV/mwA8E7Urwub
#    {
#        "mhdr": {
#            "mType": "JoinAccept",
#            "major": "LoRaWANR1"
#        },
#        "macPayload": {
#            "bytes": "cdw9aL9BJuirEGj0tc9nhv1IxBweytX+bADwTg=="
#        },
#        "mic": "d4af0b9b"
#    }
#    MCRootKey:   7D:F7:6B:0C:1A:B8:99:B3:3E:42:F0:47:B9:1B:54:6F
#    MCKEKey:     8C:B8:66:5E:0C:0E:0B:64:5B:2E:D9:E4:8A:19:27:7C
#    AppSKey:     F0:A1:37:7C:0A:34:A0:8B:2E:28:9F:56:FF:C5:18:68
#    NwkSKey:     01:0D:0D:74:30:B3:35:A4:0E:8D:5D:73:CF:9F:41:34
#    DBIntKey:    7A:C4:7C:65:FE:25:9B:B6:54:BD:26:35:19:F8:9C:8E
#    DevEUI:      00:80:E1:15:05:CA:4D:16
#    AppEUI:      01:01:01:01:01:01:01:01
#    DevAddr:     05:86:22:6F
#
# 3. 上下行数据 - 未确认帧
#    UnconfirmedDataUp : QG8ihgWABgBjGOjGMUNiJIQ=
#    Data: 11223344
#    {
#        "mhdr": {
#            "mType": "UnconfirmedDataUp",
#            "major": "LoRaWANR1"
#        },
#        "macPayload": {
#            "fhdr": {
#                "devAddr": "0586226f",
#                "fCtrl": {
#                    "adr": true,
#                    "adrAckReq": false,
#                    "ack": false,
#                    "fPending": false,
#                    "classB": false
#                },
#                "fCnt": 6,
#                "fOpts": null
#            },
#            "fPort": 99,
#            "frmPayload": [
#                {
#                    "bytes": "GOjGMQ=="
#                }
#            ]
#        },
#        "mic": "43622484"
#    }
#
#    UnconfirmedDataDown : YG8ihgWVAgADVQD/AQGaKmzGeh32dA==
#    Data: 44332211
#    {
#        "mhdr": {
#            "mType": "UnconfirmedDataDown",
#            "major": "LoRaWANR1"
#        },
#        "macPayload": {
#            "fhdr": {
#                "devAddr": "0586226f",
#                "fCtrl": {
#                    "adr": true,
#                    "adrAckReq": false,
#                    "ack": false,
#                    "fPending": true,
#                    "classB": true
#                },
#                "fCnt": 2,
#                "fOpts": [
#                    {
#                        "cid": "LinkADRReq",
#                        "payload": {
#                            "dataRate": 5,
#                            "txPower": 5,
#                            "chMask": [
#                                false,
#                                false,
#                                false,
#                                false,
#                                false,
#                                false,
#                                false,
#                                false,
#                                true,
#                                true,
#                                true,
#                                true,
#                                true,
#                                true,
#                                true,
#                                true
#                            ],
#                            "redundancy": {
#                                "chMaskCntl": 0,
#                                "nbRep": 1
#                            }
#                        }
#                    }
#                ]
#            },
#            "fPort": 1,
#            "frmPayload": [
#                {
#                    "bytes": "mipsxg=="
#                }
#            ]
#        },
#        "mic": "7a1df674"
#    }

if __name__ == '__main__':
    print("LoRaWAN Parser: v1.0")

    while True:
        print(f"Current AppKey : {g_app_key.hex()}")
        print(f"Current AppSKey: {g_app_skey.hex()}")
        print(f"Current NwkSKey: {g_nwk_skey.hex()}")

        packet = input("Please input a LoRaWAN packet (or type 'q' to quit): ")
        if packet.strip().lower() in ['q', 'quit']:
            break
        logger.debug(f"Packet: {packet}")

        decode = base64.b64decode(packet)
        logger.debug(f"origin data: {decode.hex()}")

        result = packet_parser(decode)
        print(f"\n----- Parser Result -----")
        print(json.dumps(result, indent=4))
        print("")