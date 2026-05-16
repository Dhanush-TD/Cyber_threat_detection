import React, { useEffect, useState } from "react";
import "./App.css";

import { io } from "socket.io-client";

import {
  PieChart,
  Pie,
  Cell,
  Tooltip,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  ResponsiveContainer,
} from "recharts";

const socket = io("http://127.0.0.1:8000");

function App() {

  // =========================================
  // STATES
  // =========================================

  const [logs, setLogs] = useState([]);

  const [alerts, setAlerts] = useState([]);

  const [chartData, setChartData] = useState([]);

  const [totalPackets, setTotalPackets] = useState(0);

  const [threats, setThreats] = useState(0);

  const [safeTraffic, setSafeTraffic] = useState(0);

  const [highRisk, setHighRisk] = useState(0);

  // =========================================
  // SOCKET
  // =========================================

  useEffect(() => {

    socket.on("connect", () => {

      console.log("✅ Connected to Backend");

    });

    socket.on("traffic_update", (data) => {

      console.log("🚨 Live Packet:", data);

      // =====================================
      // TOTAL PACKETS
      // =====================================

      setTotalPackets((prev) => prev + 1);

      // =====================================
      // THREAT COUNTS
      // =====================================

      if (data.threat !== "BENIGN") {

        setThreats((prev) => prev + 1);

      } else {

        setSafeTraffic((prev) => prev + 1);
      }

      // =====================================
      // HIGH RISK
      // =====================================

      if (data.severity === "HIGH") {

        setHighRisk((prev) => prev + 1);
      }

      // =====================================
      // HISTORY (LAST 15)
      // =====================================

      setLogs((prev) => {

        const updated = [data, ...prev];

        return updated.slice(0, 15);

      });

      // =====================================
      // ALERTS (LAST 15)
      // =====================================

      if (data.threat !== "BENIGN") {

        setAlerts((prev) => {

          const updated = [data, ...prev];

          return updated.slice(0, 15);

        });
      }

      // =====================================
      // LIVE GRAPH
      // =====================================

      setChartData((prev) => {

        const updated = [

          ...prev,

          {
            time: data.time,

            threats:
              data.threat !== "BENIGN"
                ? 1
                : 0,
          },
        ];

        return updated.slice(-15);

      });

    });

    return () => {

      socket.off("traffic_update");

    };

  }, []);

  // =========================================
  // PIE DATA
  // =========================================

  const pieData = [

    {
      name: "Safe",
      value: safeTraffic,
    },

    {
      name: "Threats",
      value: threats,
    },
  ];

  // =========================================
  // COLORS
  // =========================================

  const COLORS = [

    "#00C49F",
    "#ff4d4f",

  ];

  // =========================================
  // EXPORT LOGS
  // =========================================

  const exportLogs = () => {

    const dataStr =
      "data:text/json;charset=utf-8," +
      encodeURIComponent(
        JSON.stringify(logs, null, 2)
      );

    const downloadAnchor =
      document.createElement("a");

    downloadAnchor.setAttribute(
      "href",
      dataStr
    );

    downloadAnchor.setAttribute(
      "download",
      "threat_logs.json"
    );

    document.body.appendChild(
      downloadAnchor
    );

    downloadAnchor.click();

    downloadAnchor.remove();

  };

  // =========================================
  // UI
  // =========================================

  return (

    <div className="app">

      {/* ================================= */}
      {/* HEADER */}
      {/* ================================= */}

      <div className="top-bar">

        <h1>
          AI Cyber Threat Detector
        </h1>

        <button
          className="export-btn"
          onClick={exportLogs}
        >
          Export Logs
        </button>

      </div>

      {/* ================================= */}
      {/* STATS */}
      {/* ================================= */}

      <div className="stats-grid">

        <div className="stat-card">

          <h3>Total Packets</h3>

          <h1>{totalPackets}</h1>

        </div>

        <div className="stat-card">

          <h3>Threats</h3>

          <h1>{threats}</h1>

        </div>

        <div className="stat-card">

          <h3>Safe Traffic</h3>

          <h1>{safeTraffic}</h1>

        </div>

        <div className="stat-card danger">

          <h3>High Risk</h3>

          <h1>{highRisk}</h1>

        </div>

      </div>

      {/* ================================= */}
      {/* CHARTS */}
      {/* ================================= */}

      <div className="charts-grid">

        {/* PIE */}

        <div className="chart-card">

          <h2>
            Threat Distribution
          </h2>

          <ResponsiveContainer
            width="100%"
            height={280}
          >

            <PieChart>

              <Pie
                data={pieData}
                cx="50%"
                cy="50%"
                outerRadius={90}
                dataKey="value"
              >

                {

                  pieData.map(
                    (entry, index) => (

                      <Cell
                        key={index}
                        fill={COLORS[index]}
                      />

                    )
                  )
                }

              </Pie>

              <Tooltip />

            </PieChart>

          </ResponsiveContainer>

        </div>

        {/* LINE */}

        <div className="chart-card">

          <h2>
            Live Threat Activity
          </h2>

          <ResponsiveContainer
            width="100%"
            height={280}
          >

            <LineChart
              data={chartData}
            >

              <CartesianGrid
                strokeDasharray="3 3"
                stroke="#2a3655"
              />

              <XAxis
                dataKey="time"
                stroke="#ccc"
              />

              <YAxis
                domain={[0, 1]}
                ticks={[0, 1]}
                stroke="#ccc"
              />

              <Tooltip />

              <Line
                type="monotone"
                dataKey="threats"
                stroke="#ff4d4f"
                strokeWidth={3}
                dot={{ r: 4 }}
              />

            </LineChart>

          </ResponsiveContainer>

        </div>

      </div>

      {/* ================================= */}
      {/* ALERTS */}
      {/* ================================= */}

      <div className="section">

        <h2>
          🚨 Recent Threat Alerts
        </h2>

        {

          alerts.length === 0 ? (

            <div className="empty-box">

              No threats detected

            </div>

          ) : (

            alerts.map((alert, index) => (

              <div
                key={index}
                className={`alert ${alert.severity.toLowerCase()}`}
              >

                <span>

                  {alert.time}

                </span>

                <span>

                  {alert.threat}

                </span>

              </div>

            ))
          )
        }

      </div>

      {/* ================================= */}
      {/* HISTORY */}
      {/* ================================= */}

      <div className="section">

        <h2>
          Threat History
        </h2>

        <div className="table-wrapper">

          <table>

            <thead>

              <tr>

                <th>Time</th>

                <th>Source</th>

                <th>Destination</th>

                <th>Threat</th>

                <th>Severity</th>

                <th>Confidence</th>

              </tr>

            </thead>

            <tbody>

              {

                logs.map((log, index) => (

                  <tr key={index}>

                    <td>{log.time}</td>

                    <td>{log.src}</td>

                    <td>{log.dst}</td>

                    <td>{log.threat}</td>

                    <td>

                      <span
                        className={`badge ${log.severity.toLowerCase()}`}
                      >

                        {log.severity}

                      </span>

                    </td>

                    <td>

                      {log.confidence}%

                    </td>

                  </tr>

                ))
              }

            </tbody>

          </table>

        </div>

      </div>

    </div>
  );
}

export default App;