import logging
import requests

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (
    CONFIG_DISPATCHER,
    MAIN_DISPATCHER,
    DEAD_DISPATCHER,
    set_ev_cls
)
from os_ken.lib import hub
from os_ken.lib.packet import packet, ethernet, ether_types, ipv4
from os_ken.ofproto import ofproto_v1_3


FLASK_API_URL = "http://127.0.0.1:5000/api/flow_stats"
STATS_INTERVAL = 5
HTTP_TIMEOUT = 2


class NetworkMonitorController(app_manager.OSKenApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(NetworkMonitorController, self).__init__(*args, **kwargs)

        self.mac_to_port = {}
        self.datapaths = {}

        self.logger.setLevel(logging.INFO)

        self.stats_thread = hub.spawn(self.stats_loop)

        self.logger.info("Network Monitoring SDN Controller Started")

    @set_ev_cls(
        ofp_event.EventOFPStateChange,
        [MAIN_DISPATCHER, DEAD_DISPATCHER]
    )
    def switch_state_handler(self, ev):

        dp = ev.datapath

        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
            self.logger.info("Switch s%s connected", dp.id)

        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)
            self.logger.info("Switch s%s disconnected", dp.id)

    def add_flow(self, dp, priority, match, actions,
                 buffer_id=None):

        parser = dp.ofproto_parser
        ofproto = dp.ofproto

        instructions = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                actions
            )
        ]

        params = {
            "datapath": dp,
            "priority": priority,
            "match": match,
            "instructions": instructions,
            "idle_timeout": 0 if priority == 0 else 60
        }

        if buffer_id is not None:
            params["buffer_id"] = buffer_id

        dp.send_msg(parser.OFPFlowMod(**params))

    @set_ev_cls(
        ofp_event.EventOFPSwitchFeatures,
        CONFIG_DISPATCHER
    )
    def switch_features_handler(self, ev):

        dp = ev.msg.datapath
        parser = dp.ofproto_parser
        ofproto = dp.ofproto

        match = parser.OFPMatch()

        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER
            )
        ]

        self.add_flow(dp, 0, match, actions)

        self.logger.info(
            "Table-miss flow installed on s%s", dp.id
        )

    @set_ev_cls(
        ofp_event.EventOFPPacketIn,
        MAIN_DISPATCHER
    )
    def packet_in_handler(self, ev):

        msg = ev.msg
        dp = msg.datapath
        ofproto = dp.ofproto
        parser = dp.ofproto_parser

        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:
            return

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        src = eth.src
        dst = eth.dst

        dpid = dp.id

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        out_port = self.mac_to_port[dpid].get(
            dst, ofproto.OFPP_FLOOD
        )

        actions = [
            parser.OFPActionOutput(out_port)
        ]

        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        flow_installed = False

        if ip_pkt and out_port != ofproto.OFPP_FLOOD:

            match = parser.OFPMatch(
                in_port=in_port,
                eth_type=ether_types.ETH_TYPE_IP,
                ipv4_src=ip_pkt.src,
                ipv4_dst=ip_pkt.dst
            )

            buffer_id = (
                msg.buffer_id
                if msg.buffer_id != ofproto.OFP_NO_BUFFER
                else None
            )

            self.add_flow(
                dp,
                10,
                match,
                actions,
                buffer_id
            )

            flow_installed = True

        elif out_port != ofproto.OFPP_FLOOD:

            match = parser.OFPMatch(
                in_port=in_port,
                eth_dst=dst
            )

            buffer_id = (
                msg.buffer_id
                if msg.buffer_id != ofproto.OFP_NO_BUFFER
                else None
            )

            self.add_flow(
                dp,
                1,
                match,
                actions,
                buffer_id
            )

            flow_installed = True

        if flow_installed and msg.buffer_id != ofproto.OFP_NO_BUFFER:
            return

        out = parser.OFPPacketOut(
            datapath=dp,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=(
                msg.data
                if msg.buffer_id == ofproto.OFP_NO_BUFFER
                else None
            )
        )

        dp.send_msg(out)

    def stats_loop(self):

        while True:

            for dp in list(self.datapaths.values()):
                self.request_stats(dp)

            hub.sleep(STATS_INTERVAL)

    def request_stats(self, dp):

        parser = dp.ofproto_parser
        ofproto = dp.ofproto

        request = parser.OFPFlowStatsRequest(
            datapath=dp,
            table_id=ofproto.OFPTT_ALL,
            out_port=ofproto.OFPP_ANY,
            out_group=ofproto.OFPG_ANY,
            cookie=0,
            cookie_mask=0,
            match=parser.OFPMatch()
        )

        dp.send_msg(request)

        self.logger.info(
            "Requested flow statistics from s%s", dp.id
        )

    @set_ev_cls(
        ofp_event.EventOFPFlowStatsReply,
        MAIN_DISPATCHER
    )
    def flow_stats_handler(self, ev):

        dp = ev.msg.datapath
        switch_id = "s{}".format(dp.id)

        for stat in ev.msg.body:

            if stat.priority < 10:
                continue

            match = stat.match

            source = match.get("ipv4_src")
            destination = match.get("ipv4_dst")

            if not source or not destination:
                continue

            payload = {
                "switch_id": switch_id,
                "source": source,
                "destination": destination,
                "packet_count": int(stat.packet_count),
                "byte_count": int(stat.byte_count)
            }

            self.logger.info(
                "Flow statistics: %s", payload
            )

            self.send_to_flask(payload)

    def send_to_flask(self, payload):

        try:

            response = requests.post(
                FLASK_API_URL,
                json=payload,
                timeout=HTTP_TIMEOUT
            )

            response.raise_for_status()

            self.logger.info(
                "Flow statistics sent to Flask. HTTP %s",
                response.status_code
            )

        except requests.RequestException as error:

            self.logger.warning(
                "Flask API communication failed: %s",
                error
            )
