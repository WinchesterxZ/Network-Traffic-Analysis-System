"""Server-rendered page shells. Data loads through the JSON API."""
from flask import Blueprint, render_template

pages = Blueprint("pages", __name__)


@pages.route("/")
def overview():
    return render_template("overview.html", page="overview",
                           title="Overview")


@pages.route("/traffic")
def traffic():
    return render_template("traffic.html", page="traffic",
                           title="Live traffic")


@pages.route("/alerts")
def alerts():
    return render_template("alerts.html", page="alerts",
                           title="Security alerts")


@pages.route("/analysis")
def analysis():
    return render_template("analysis.html", page="analysis",
                           title="Network analysis")


@pages.route("/rules")
def rules():
    return render_template("rules.html", page="rules",
                           title="Detection rules")


@pages.route("/captures")
def captures():
    return render_template("captures.html", page="captures",
                           title="Capture files")


@pages.route("/settings")
def settings():
    return render_template("settings.html", page="settings",
                           title="Settings")
