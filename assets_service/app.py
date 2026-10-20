"""Asset Management Service (port 5002).

Author: Zenab Bassam
"""
from flask import Flask, jsonify, request

from assets_service.database import get_connection, init_db
from assets_service.models import (ASSET_TYPES, CRITICALITY, STATUSES,
                                   AssetModel, match_choice, valid_ip)
from common.auth import ADMIN, ANALYST, AUDITOR, roles_required

app = Flask(__name__)


def error(message, code):
    """Build a standard error response."""
    return jsonify({"status": "error", "message": message}), code


def owner_name(owner_id):
    """Return the full name of the user with this id, or None."""
    conn = get_connection()
    user = conn.execute("SELECT full_name FROM users WHERE id=?",
                        (owner_id,)).fetchone()
    conn.close()
    return user["full_name"] if user else None


@app.route("/assets", methods=["POST"])
@roles_required(ADMIN)
def add_asset():
    """Add a new asset (Admin only). Route owner: Zenab Bassam."""
    data = request.get_json(silent=True) or {}
    required = ["name", "asset_type", "ip_address", "department", "owner_id",
                "criticality"]
    missing = [f for f in required if not str(data.get(f, "")).strip()]
    if missing:
        return error(f"Missing required fields: {', '.join(missing)}", 400)

    owner = owner_name(data["owner_id"])
    if owner is None:
        return error("Owner user not found", 404)

    asset_type = match_choice(data["asset_type"], ASSET_TYPES)
    if asset_type is None:
        return error(f"Invalid asset type. Choose from: {ASSET_TYPES}", 400)
    if not valid_ip(data["ip_address"]):
        return error("Invalid IP address format", 400)
    criticality = match_choice(data["criticality"], CRITICALITY)
    if criticality is None:
        return error(f"Invalid criticality. Choose from: {CRITICALITY}", 400)
    status = match_choice(data.get("status", "Active"), STATUSES)
    if status is None:
        return error(f"Invalid status. Choose from: {STATUSES}", 400)

    new_id = AssetModel.create(
        data["name"].strip(), asset_type, data["ip_address"].strip(),
        data["department"], owner, criticality, status,
        data.get("operating_system"), data.get("location"),
        owner_id=data["owner_id"])
    return jsonify({"status": "success", "message": "Asset created",
                    "asset": AssetModel.get_by_id(new_id)}), 201


@app.route("/assets/search", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def search_assets():
    """Search assets by name, type, IP, department or criticality.

    Example: /assets/search?type=Server&criticality=High
    Route owner: Zenab Bassam.
    """
    assets = AssetModel.search(request.args.get("name"),
                               request.args.get("type"),
                               request.args.get("ip"),
                               request.args.get("department"),
                               request.args.get("criticality"))
    return jsonify({"status": "success", "count": len(assets),
                    "assets": assets}), 200


@app.route("/assets", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def get_all_assets():
    """Return all assets (Admin, Auditor). Route owner: Zenab Bassam."""
    assets = AssetModel.get_all()
    return jsonify({"status": "success", "count": len(assets),
                    "assets": assets}), 200


@app.route("/assets/<int:asset_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_asset(asset_id):
    """Return one asset (Admin, Analyst, Auditor). Owner: Zenab Bassam."""
    asset = AssetModel.get_by_id(asset_id)
    if asset is None:
        return error("Asset not found", 404)
    return jsonify({"status": "success", "asset": asset}), 200


@app.route("/assets/<int:asset_id>", methods=["PUT"])
@roles_required(ADMIN)
def update_asset(asset_id):
    """Update an asset (Admin only). Route owner: Zenab Bassam."""
    if AssetModel.get_by_id(asset_id) is None:
        return error("Asset not found", 404)
    data = request.get_json(silent=True) or {}
    allowed = {"name", "owner_id", "department", "criticality", "status",
               "location"}
    fields = {k: v for k, v in data.items() if k in allowed}
    if not fields:
        return error("No valid fields to update", 400)
    if "owner_id" in fields:
        owner = owner_name(fields["owner_id"])
        if owner is None:
            return error("Owner user not found", 404)
        fields["owner"] = owner
    if "name" in fields and not str(fields["name"]).strip():
        return error("Asset name cannot be empty", 400)
    if "criticality" in fields:
        fields["criticality"] = match_choice(fields["criticality"],
                                             CRITICALITY)
        if fields["criticality"] is None:
            return error(f"Invalid criticality. Choose from: {CRITICALITY}",
                         400)
    if "status" in fields:
        fields["status"] = match_choice(fields["status"], STATUSES)
        if fields["status"] is None:
            return error(f"Invalid status. Choose from: {STATUSES}", 400)

    AssetModel.update(asset_id, fields)
    return jsonify({"status": "success", "message": "Asset updated",
                    "asset": AssetModel.get_by_id(asset_id)}), 200


@app.route("/assets/<int:asset_id>", methods=["DELETE"])
@roles_required(ADMIN)
def delete_asset(asset_id):
    """Delete an asset (Admin only). Route owner: Zenab Bassam."""
    if AssetModel.get_by_id(asset_id) is None:
        return error("Asset not found", 404)
    AssetModel.delete(asset_id)
    return jsonify({"status": "success", "message": "Asset deleted"}), 200


if __name__ == "__main__":
    init_db()
    app.run(port=5002, debug=True)