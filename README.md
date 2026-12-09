# Network-Intrusion-Monitor
Small internet-connected devices such as sensors, cameras and smart meters (the Internet of Things, or IoT) are easy to attack. They are cheap, rarely patched, and often run with default passwords. A single compromised device can flood a network with traffic, leak data or be used to attack other machines.

A common defense is a gateway that sits between the devices and the rest of the network and watches what each device does. Commercial intrusion detection systems are costly and need real hardware, and most rely on known attack signatures. A device that behaves in a new way, or simply differently from usual, slips past signature checks.

This project builds a small gateway that takes the opposite approach. It learns what normal traffic looks like for each device, flags anything that departs from it, and cuts off the offending device automatically. The original plan used a Raspberry Pi gateway and ESP32 sensor boards. With no hardware budget, the whole system was built in software: a Python simulator stands in for the ESP32 devices and a Flask web server stands in for the Pi.
