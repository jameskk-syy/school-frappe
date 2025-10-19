import json
import re
import frappe
from frappe import auth
from frappe import _
import jwt
from datetime import datetime, timedelta
from frappe.utils import now,flt
from frappe.utils.password import update_password
import holidays
from frappe.utils import getdate


SECRET_KEY = frappe.conf.get("secret_key", "frappe-default-secret")


@frappe.whitelist(allow_guest=True)
def login():
    try:
        data = json.loads(frappe.request.data)
        usr = data.get("usr")
        pwd = data.get("pwd")

        if not usr or not pwd:
            frappe.throw("Username and password are required")

        login_manager = frappe.auth.LoginManager()
        login_manager.authenticate(user=usr, pwd=pwd)
        login_manager.post_login()

       
        frappe.clear_cache(usr)

        api_secret = generate_keys(frappe.session.user)
        user = frappe.get_doc('User', frappe.session.user)
        api_key = user.api_key

       
        roles = frappe.get_roles(user.name)

        company_name = get_user_company(user.name)
        permissions = get_doctype_permissions(frappe.session.user)
        allowed_modules = get_allowed_modules(frappe.session.user, permissions)

        token_payload = {
            "user": user.name,
            "api_key": user.api_key,
            "exp": datetime.utcnow() + timedelta(hours=4),
            "iat": datetime.utcnow()
        }
        jwt_token = jwt.encode(token_payload, SECRET_KEY, algorithm="HS256")

        frappe.response["message"] = {
            "statusCode": 200,
            "message": "Authentication successful",
            "sid": frappe.session.sid,
            "token": jwt_token,
            "api_key": api_key,
            "api_secret": api_secret,
            "username": user.username,
            "email": user.email,
            "roles": roles,
            "allowed_modules": allowed_modules,
            "companyName": company_name,
            "permissions": permissions
        }

    except frappe.exceptions.AuthenticationError:
        frappe.clear_messages()
        frappe.local.response["http_status_code"] = 401
        frappe.local.response["message"] = {
            "statusCode": 401,
            "message": "Invalid username or password"
        }
    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Login API Error")
        frappe.local.response["http_status_code"] = 500
        frappe.local.response["message"] = {
            "statusCode": 500,
            "message": f"Server error: {str(e)}"
        }

def token_required():
    auth_header = frappe.get_request_header("Authorization")
    if not auth_header:
        frappe.throw(_("Missing Authorization header"), frappe.PermissionError)

    user = None

    if auth_header.startswith("token "):
        api_key, api_secret = auth_header.split("token ")[1].strip().split(":")
        user = frappe.db.get_value("User", {"api_key": api_key})
        stored_secret = frappe.utils.password.get_decrypted_password("User", user, "api_secret")
        if stored_secret != api_secret:
            frappe.throw(_("Invalid API secret"), frappe.PermissionError)

    elif auth_header.startswith("Bearer "):
        token = auth_header.split(" ")[1]
        decoded = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        user = decoded.get("user")
        if not user:
            frappe.throw(_("Invalid token: no user info"), frappe.PermissionError)
    frappe.set_user(user)
    frappe.local.login_manager = frappe.auth.LoginManager()
    frappe.local.login_manager.user = user
    frappe.local.session_obj = frappe.sessions.Session(user=user)

    roles = frappe.get_roles(user)
    return {"user": user, "roles": roles}



def generate_keys(user):
    """Generate or refresh API keys for a user."""
    user_doc = frappe.get_doc('User', user)
    api_secret = frappe.generate_hash(length=15)

    if not user_doc.api_key:
        api_key = frappe.generate_hash(length=15)
        user_doc.api_key = api_key

    user_doc.api_secret = api_secret
    user_doc.save(ignore_permissions=True)
    return api_secret


def get_doctype_permissions(user):
    """Return a detailed dict of doctypes and the user's permissions."""
    roles = frappe.get_roles(user)

    docperms = frappe.get_all(
        "DocPerm",
        filters={"role": ["in", roles]},
        fields=["parent", "read", "write", "create", "delete", "submit"]
    )

    permissions = {}
    for perm in docperms:
        doctype = perm.parent
        if doctype not in permissions:
            permissions[doctype] = {
                "read": 0,
                "write": 0,
                "create": 0,
                "delete": 0,
                "submit": 0
            }

        permissions[doctype]["read"] = max(permissions[doctype]["read"], perm.read)
        permissions[doctype]["write"] = max(permissions[doctype]["write"], perm.write)
        permissions[doctype]["create"] = max(permissions[doctype]["create"], perm.create)
        permissions[doctype]["delete"] = max(permissions[doctype]["delete"], perm.delete)
        permissions[doctype]["submit"] = max(permissions[doctype]["submit"], perm.submit)

    return permissions


def get_allowed_modules(user, permissions):
    """Get allowed modules derived from Doctypes the user can access."""
    doctypes = list(permissions.keys())
    modules = set()

    for dt in doctypes:
        try:
            module = frappe.db.get_value("DocType", dt, "module")
            if module:
                modules.add(module)
        except frappe.DoesNotExistError:
            pass
    user_doc = frappe.get_doc("User", user)
    blocked = user_doc.block_modules or []
    modules = [m for m in modules if m not in blocked]

    return list(modules)



def get_user_company(user):
    """Get company even if not linked directly to User."""
    user_default = frappe.defaults.get_user_default(user, "company")
    if user_default:
        return user_default
    global_default = frappe.defaults.get_global_default("company")
    if global_default:
        return global_default
    
    company = frappe.db.get_value("Company", {}, "name")
    if company:
        return company

    return None

@frappe.whitelist(allow_guest=True)
def create_room():
    """
    API endpoint to create one or multiple Room documents.
    Accepts a JSON array (list) of objects with:
        room_name, room_number, seating_capacity
    Example payload:
    [
        {"room_name": "Room A", "room_number": "A101", "seating_capacity": 30},
        {"room_name": "Room B", "room_number": "B102", "seating_capacity": 50}
    ]
    """
    user = token_required()

    try:
        data = json.loads(frappe.request.data)

        # Normalize to a list for uniform processing
        if not isinstance(data, list):
            data = [data]

        created_rooms = []

        for item in data:
            room_name = item.get("room_name")
            room_number = item.get("room_number")
            seating_capacity = item.get("seating_capacity")

            if not room_name or not room_number or not seating_capacity:
                return {
                    "statusCode": 400,
                    "message": "Missing required fields: room_name, room_number, seating_capacity"
                }

            # Check if the room already exists by room_number
            existing = frappe.db.exists("Room", {"room_number": room_number})
            if existing:
                continue  # skip duplicates

            room_doc = frappe.get_doc({
                "doctype": "Room",
                "room_name": room_name,
                "room_number": room_number,
                "seating_capacity": seating_capacity
            })
            room_doc.insert(ignore_permissions=True)
            created_rooms.append(room_doc.name)

        frappe.db.commit()

        return {
            "statusCode": 200,
            "message": "rooms created successfully",
            "data": created_rooms
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Bulk Room Creation Error")
        frappe.local.response["http_status_code"] = 500
        return {
            "statusCode": 500,
            "message": f"Error creating rooms: {str(e)}"
        }

@frappe.whitelist(allow_guest=True)
def update_room():
    """
    API endpoint to update one or multiple Room documents.
    Accepts a JSON array (list) of objects with:
        name (or room_number), room_name, room_number, seating_capacity
    Example payload:
    [
        {"name": "ROOM-0001", "room_name": "Room A", "room_number": "A101", "seating_capacity": 35},
        {"room_number": "B102", "room_name": "Room B Updated", "seating_capacity": 55}
    ]
    """
    user = token_required()

    try:
        data = json.loads(frappe.request.data)

        # Ensure data is a list
        if not isinstance(data, list):
            data = [data]

        updated_rooms = []
        skipped_rooms = []

        for item in data:
            room_name = item.get("room_name")
            room_number = item.get("room_number")
            seating_capacity = item.get("seating_capacity")
            room_id = item.get("name")

            # Find existing room either by 'name' or 'room_number'
            if room_id:
                room_doc = frappe.get_doc("Room", room_id)
            elif room_number:
                room_id = frappe.db.exists("Room", {"room_number": room_number})
                if not room_id:
                    skipped_rooms.append({"room_number": room_number, "reason": "Room not found"})
                    continue
                room_doc = frappe.get_doc("Room", room_id)
            else:
                skipped_rooms.append({"data": item, "reason": "Missing name or room_number"})
                continue

            # Update fields if provided
            if room_name:
                room_doc.room_name = room_name
            if room_number:
                room_doc.room_number = room_number
            if seating_capacity:
                room_doc.seating_capacity = seating_capacity

            room_doc.save(ignore_permissions=True)
            updated_rooms.append(room_doc.name)

        frappe.db.commit()

        return {
            "statusCode": 200,
            "message": "Rooms updated successfully",
            "updated": updated_rooms,
            "skipped": skipped_rooms
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Bulk Room Update Error")
        frappe.local.response["http_status_code"] = 500
        return {
            "statusCode": 500,
            "message": f"Error updating rooms: {str(e)}"
        }

  
@frappe.whitelist(allow_guest=True)
def get_all_rooms():
    """
    API endpoint to fetch all Room records.
    Returns: JSON list of all rooms with their fields
    """
    user = token_required()
    try:
        rooms = frappe.get_all(
            "Room",
            fields=["name", "room_name", "room_number", "seating_capacity"],
            order_by="creation desc"
        )

        if not rooms:
            frappe.local.response["http_status_code"] = 404
            return {
                "statusCode": 404,
                "message": "No rooms found",
                "data": []
            }

        return {
            "statusCode": 200,
            "message": "Rooms retrieved successfully",
            "data": rooms
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Get All Rooms Error")
        frappe.local.response["http_status_code"] = 500
        return {
            "statusCode": 500,
            "message": f"Error fetching rooms: {str(e)}"
        }


@frappe.whitelist(allow_guest=True)
def create_program():
    """
    API endpoint to create one or more Programs with linked Department, Hero Image, and optional Course child table.

    Expected JSON (single or multiple):
    [
        {
            "program_name": "Bachelor of Science in IT",
            "program_abbreviation": "BSc IT",
            "department": "ICT Department",
            "hero_image": "/files/it_program.jpg",
            "courses": [
                {"course": "Programming Fundamentals"},
                {"course": "Database Systems"}
            ]
        },
        {
            "program_name": "Bachelor of Commerce",
            "program_abbreviation": "BCom",
            "department": "Business Studies",
            "hero_image": "/files/bcom_program.jpg"
        }
    ]
    """
    user = token_required()

    try:
        data = json.loads(frappe.request.data)

        if isinstance(data, dict):
            data = [data]

        created_programs = []

        for item in data:
            program_name = item.get("program_name")
            program_abbreviation = item.get("program_abbreviation")
            department = item.get("department")
            hero_image = item.get("hero_image")
            courses = item.get("courses", [])

            if not (program_name and program_abbreviation and department):
                return {
                    "statusCode": 400,
                    "message": "Missing required fields: program_name, program_abbreviation, department"
                }

            program_doc = frappe.get_doc({
                "doctype": "Program",
                "program_name": program_name,
                "program_abbreviation": program_abbreviation,
                "department": department,
                "hero_image": hero_image
            })
            
            for course in courses:
                course_value = course.get("course")
                if course_value:
                    program_doc.append("courses", {"course": course_value})

            program_doc.insert(ignore_permissions=True)
            frappe.db.commit()

            created_programs.append({
                "name": program_doc.name,
                "program_name": program_doc.program_name,
                "program_abbreviation": program_doc.program_abbreviation,
                "department": program_doc.department,
                "hero_image": program_doc.hero_image,
            })

        return {
            "statusCode": 200,
            "message": "program created successfully",
            "data": created_programs
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Program Creation Error")
        frappe.local.response["http_status_code"] = 500
        return {
            "statusCode": 500,
            "message": f"Error creating programs: {str(e)}"
        }
   

@frappe.whitelist(allow_guest=True)
def update_programs():
    """
    API endpoint to update multiple programs at once.
    Expects JSON: array of program objects:
    [
        {
            "name": "PROGRAM_DOCNAME",  # required
            "program_name": "Updated Name",  # optional
            "program_abbreviation": "Updated Abbreviation",  # optional
            "department": "Updated Department",  # optional
            "hero_image": "/files/new_image.jpg"  # optional
        },
        ...
    ]
    """
    user = token_required()
    try:
        data_list = json.loads(frappe.request.data)

        if not isinstance(data_list, list):
            return {
                "statusCode": 400,
                "message": "Expected an array of program objects"
            }

        updated_programs = []

        for data in data_list:
            docname = data.get("name")
            if not docname:
                return {
                    "statusCode": 200,
                    "message": "Programs error successfully",
                    "data": updated_programs
                }

                

            try:
                program_doc = frappe.get_doc("Program", docname)

                # Update allowed fields
                for field in ["program_name", "program_abbreviation", "department", "hero_image"]:
                    if field in data:
                        program_doc.set(field, data[field])

                program_doc.save(ignore_permissions=True)
                updated_programs.append({
                    "name": program_doc.name,
                    "program_name": program_doc.program_name,
                    "program_abbreviation": program_doc.program_abbreviation,
                    "department": program_doc.department,
                    "hero_image": program_doc.hero_image
                })
            except frappe.DoesNotExistError:
                frappe.log_error(f"Program not found: {docname}", "Program Bulk Update")

        frappe.db.commit()

        return {
            "statusCode": 200,
            "message": "Programs updated successfully",
            "data": updated_programs
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Program Bulk Update Error")
        frappe.local.response["http_status_code"] = 500
        return {
            "statusCode": 500,
            "message": f"Error updating programs: {str(e)}"
        }


@frappe.whitelist(allow_guest=True)
def create_course_with_topics():
    user = token_required()
    try:
        data = json.loads(frappe.request.data)

        course_name = data.get("course_name")
        department = data.get("department")
        description = data.get("description")
        program_name = data.get("program")
        topics = data.get("topics", [])

        if not course_name  or not program_name:
            return {"statusCode": 400, "message": "Missing required fields"}

        topic_links = []
        for t in topics:
            topic_name = t.get("topic_name")
            topic_desc = t.get("description", "")

            if not topic_name:
                continue

            existing = frappe.db.exists("Topic", {"topic_name": topic_name})
            if existing:
                topic_doc = frappe.get_doc("Topic", existing)
            else:
                topic_doc = frappe.get_doc({
                    "doctype": "Topic",
                    "topic_name": topic_name,
                    "description": topic_desc
                })
                topic_doc.insert(ignore_permissions=True)
            topic_links.append(topic_doc.name)

        course_doc = frappe.get_doc({
            "doctype": "Course",
            "course_name": course_name,
            "department": department,
            "description": description,
            "topics": []
        })

        for topic_id in topic_links:
            course_doc.append("topics", {
                "topic": topic_id,
                "topic_name": frappe.db.get_value("Topic", topic_id, "topic_name")
            })

        course_doc.insert(ignore_permissions=True)


        program_exists = frappe.db.exists("Program", {"program_name": program_name})
        if not program_exists:
            return {"statusCode": 404, "message": f"Program '{program_name}' not found"}

        program_doc = frappe.get_doc("Program", {"program_name": program_name})
        program_doc.append("courses", {
            "course": course_doc.name,
            # "course_name": course_name
        })
        program_doc.save(ignore_permissions=True)

        frappe.db.commit()

        return {
            "statusCode": 200,
            "message": "Course and Topics created successfully",
            "course": course_doc.name,
            "topics": topic_links
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Create Course API Error")
        return {
            "statusCode": 500,
            "message": f"Error creating course: {str(e)}"
        }

#create topic questions  and  answers
@frappe.whitelist(allow_guest=True)
def create_quiz_with_questions():
    user = token_required()
    try:
        data = json.loads(frappe.request.data)

        topic_name = data.get("topic")
        title = data.get("title")
        passing_score = data.get("passing_score")
        duration = data.get("duration")
        grading_basis = data.get("grading_basis")
        is_time_bound = data.get("is_time_bound", 0)
        questions = data.get("questions", [])

        if not topic_name or not title or not questions:
            return {
                "statusCode": 400,
                "message": "Missing required fields (topic, title, or questions)"
            }

        duration_raw = data.get("duration")
        duration_in_seconds = parse_duration(duration_raw) if duration_raw else 0

        quiz_doc = frappe.get_doc({
            "doctype": "Quiz",
            "title": title,
            "passing_score": passing_score,
            "duration": duration_in_seconds,
            "grading_basis": grading_basis,
            "is_time_bound": is_time_bound,
            "question": []
        })

        for q in questions:
            question_text = q.get("question")
            options = q.get("options", [])

            if not question_text:
                continue

            question_doc = frappe.get_doc({
                "doctype": "Question",
                "question": question_text,
                "options": []
            })

            for opt in options:
                question_doc.append("options", {
                    "option": opt.get("option"),
                    "is_correct": opt.get("is_correct", 0)
                })

            question_doc.insert(ignore_permissions=True)

            quiz_doc.append("question", {
                "question_link": question_doc.name
            })

        quiz_doc.insert(ignore_permissions=True)

        topic_exists = frappe.db.exists("Topic", {"topic_name": topic_name})
        if not topic_exists:
            return {
                "statusCode": 404,
                "message": f"Topic '{topic_name}' not found"
            }

        topic_doc = frappe.get_doc("Topic", {"topic_name": topic_name})
        topic_doc.append("topic_content", {
            "content_type": "Quiz",
            "content": quiz_doc.name
        })
        topic_doc.save(ignore_permissions=True)

        frappe.db.commit()

        return {
            "statusCode": 200,
            "message": "Quiz created successfully and linked to Topic",
            "quiz": quiz_doc.name
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Create Quiz API Error")
        return {
            "statusCode": 500,
            "message": f"Error creating quiz: {str(e)}"
        }

#create topic videos for class
@frappe.whitelist(allow_guest=True)
def create_videos_quiz_content():
    user = token_required()
    try:
        data = json.loads(frappe.request.data)
        topic_name = data.get("topic")
        videos = data.get("videos")

        if not topic_name or not videos:
            return {
                "statusCode": 400,
                "message": "Missing required fields (topic or videos list)"
            }

        topic_exists = frappe.db.exists("Topic", {"topic_name": topic_name})
        if not topic_exists:
            return {
                "statusCode": 404,
                "message": f"Topic '{topic_name}' not found"
            }

        topic_doc = frappe.get_doc("Topic", {"topic_name": topic_name})

        created_videos = []

        for vid in videos:
            title = vid.get("title")
            url = vid.get("url")
            publish_date = vid.get("publish_date")
            provider = vid.get("provider")
            description = vid.get("description")
            duration_raw = vid.get("duration")

            if not title or not url or not publish_date or not provider:
                frappe.log_error(f"Missing required fields in video data: {vid}")
                continue

            duration_in_seconds = parse_duration(duration_raw) if duration_raw else 0

            video_doc = frappe.get_doc({
                "doctype": "Video",
                "title": title,
                "url": url,
                "description": description,
                "duration": duration_in_seconds,
                "publish_date": publish_date,
                "provider": provider,
            })
            video_doc.insert(ignore_permissions=True)

            topic_doc.append("topic_content", {
                "content_type": "Video",
                "content": video_doc.name
            })

            created_videos.append(video_doc.name)

        topic_doc.save(ignore_permissions=True)
        frappe.db.commit()

        return {
            "statusCode": 200,
            "message": "videos created and linked successfully",
            "videos": created_videos
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Create Video API Error")
        return {
            "statusCode": 500,
            "message": f"Error creating videos: {str(e)}"
        }

#creating  accademic year
@frappe.whitelist(allow_guest=True)
def create_academic_year():
    user = token_required()

    try:
        data = json.loads(frappe.request.data)

        # Ensure data is a list for uniform processing
        if not isinstance(data, list):
            data = [data]

        created_years = []

        for item in data:
            academic_year_name = item.get("academic_year_name")
            year_start_date = item.get("year_start_date")
            year_end_date = item.get("year_end_date")

            # Validate required fields
            if not (academic_year_name and year_start_date):
                continue  # skip invalid entry

            # Create the Academic Year document
            academic_doc = frappe.get_doc({
                "doctype": "Academic Year",
                "academic_year_name": academic_year_name,
                "year_start_date": year_start_date,
                "year_end_date": year_end_date,
            })
            academic_doc.insert(ignore_permissions=True)
            created_years.append({
                "name": academic_doc.name,
                "academic_year_name": academic_doc.academic_year_name,
                "year_start_date": academic_doc.year_start_date,
                "year_end_date": academic_doc.year_end_date,
            })

        frappe.db.commit()

        if not created_years:
            frappe.local.response["http_status_code"] = 400
            return {
                "statusCode": 400,
                "message": "No valid academic years to create",
                "data": []
            }

        return {
            "statusCode": 200,
            "message": "Academic years created successfully",
            "data": created_years
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Academic Year Creation Error")
        frappe.local.response["http_status_code"] = 500
        return {
            "statusCode": 500,
            "message": f"Error creating Academic years: {str(e)}"
        }

#getting  accademic years
@frappe.whitelist(allow_guest= True)
def get_academic_years():
    user = token_required() 
    try:
        academic_years = frappe.get_all(
            "Academic Year",
            fields=["name", "academic_year_name", "year_start_date", "year_end_date"],
            order_by="year_start_date desc"
        )

        if not academic_years:
            return {"statusCode": 404, "message": "No academic years found"}

        return {
            "statusCode": 200,
            "message": "Academic years fetched successfully",
            "data": academic_years
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Get Academic Years Error")
        return {"statusCode": 500, "message": f"An error occurred: {str(e)}"}

#updating  accademic year
@frappe.whitelist(allow_guest=True)
def update_academic_year():
    user = token_required()

    try:
        data = json.loads(frappe.request.data)

        frappe.log_error(message=json.dumps(data, indent=2), title="Incoming Payload for Academic Year Update")

        # Ensure data is a list
        if not isinstance(data, list):
            data = [data]

        updated_years = []

        for item in data:
            doc_name = item.get("name")  # Document name to update
            academic_year_name = item.get("academic_year_name")
            year_start_date = item.get("year_start_date")
            year_end_date = item.get("year_end_date")

            # Log each item being processed
            frappe.log_error(
                message=f"Processing item: {json.dumps(item)}",
                title=f"Processing item: {doc_name[:100] if doc_name else 'No Name'}"
            )

            # Validate required fields
            if not (doc_name and academic_year_name and year_start_date):
                frappe.log_error(
                    message=f"Skipping invalid entry: {json.dumps(item)}",
                    title=f"Invalid entry: {doc_name[:100] if doc_name else 'No Name'}"
                )
                continue  # skip invalid entry

            try:
                # Fetch existing document
                academic_doc = frappe.get_doc("Academic Year", doc_name)
                academic_doc.academic_year_name = academic_year_name
                academic_doc.year_start_date = year_start_date
                academic_doc.year_end_date = year_end_date
                academic_doc.save(ignore_permissions=True)

                frappe.log_error(
                    message=f"Updated Academic Year: {academic_doc.name}",
                    title=f"Updated: {academic_doc.name[:100]}"
                )
            except frappe.DoesNotExistError:
                # If not found, insert new document
                academic_doc = frappe.get_doc({
                    "doctype": "Academic Year",
                    "academic_year_name": academic_year_name,
                    "year_start_date": year_start_date,
                    "year_end_date": year_end_date,
                })
                academic_doc.insert(ignore_permissions=True)
                frappe.log_error(
                    message=f"Inserted new Academic Year: {academic_doc.name}",
                    title=f"Inserted: {academic_doc.name[:100]}"
                )

            updated_years.append({
                "name": academic_doc.name,
                "academic_year_name": academic_doc.academic_year_name,
                "year_start_date": academic_doc.year_start_date,
                "year_end_date": academic_doc.year_end_date,
            })

        frappe.db.commit()

        if not updated_years:
            frappe.local.response["http_status_code"] = 400
            return {
                "statusCode": 400,
                "message": "No valid academic years to update",
                "data": []
            }

        return {
            "statusCode": 200,
            "message": "Academic years updated successfully",
            "data": updated_years
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Academic Year Update Error")
        frappe.local.response["http_status_code"] = 500
        return {
            "statusCode": 500,
            "message": f"Error updating Academic years: {str(e)}"
        }

#getting topics created by user
@frappe.whitelist(allow_guest= True)
def get_topics():
    """
    API endpoint to fetch Topics created by the authenticated user.
    Requires authentication via token_required().
    """
    user = token_required()
    username = user.get("user") if isinstance(user, dict) else str(user)


    roles = [r.role for r in frappe.get_all("Has Role", filters={"parent": username}, fields=["role"])]

    is_instructor = "Instructor" in roles

    first_role = roles[0] if roles else "No Role"

    frappe.log_error(f"User '{username}' roles: {roles[:3]}... Instructor: {is_instructor}", "get_topics")

    try:
        topics = frappe.get_all(
            "Topic",
            filters={"owner": username},
            fields=["name", "topic_name", "description"],
            order_by="creation desc"
        )

        if not topics:
            return {
                "statusCode": 404,
                "message": "No topics found for this user"
            }

        return {
            "statusCode": 200,
            "message": "Topics fetched successfully",
            "is_instructor": is_instructor,
            "user": username,
            "data": topics
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Get Topics Error")
        return {
            "statusCode": 500,
            "message": f"An error occurred: {str(e)}"
        }

#getting programs created by user
@frappe.whitelist(allow_guest= True)
def get_programs():
    """
    API endpoint to fetch all Programs.
    Requires authentication via token_required().
    """
    user = token_required()

    try:
        programs = frappe.get_all(
            "Program",
            fields=[
                "name",
                "program_name",
                "program_abbreviation",
                "department",
                "hero_image"
            ],
            order_by="creation desc"
        )

        if not programs:
            return {
                "statusCode": 404,
                "message": "No programs found"
            }

        return {
            "statusCode": 200,
            "message": "Programs fetched successfully",
            "data": programs
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Get Programs Error")
        return {
            "statusCode": 500,
            "message": f"An error occurred: {str(e)}"
        }


#creating  accademic term
@frappe.whitelist(allow_guest=True)
def create_academic_term():
    """
    API endpoint to create one or multiple Academic Terms.
    Requires authentication via token_required().
    """
    user = token_required()
    username = user.get("user")
    roles = user.get("roles", [])

    # # Authorization check
    # if "Instructor" not in roles and "Education Manager" not in roles:
    #     return {
    #         "statusCode": 403,
    #         "message": "You are not authorized to create an academic term"
    #     }

    try:
        data = json.loads(frappe.request.data)

        # Ensure data is a list for uniform processing
        if not isinstance(data, list):
            data = [data]

        created_terms = []

        for item in data:
            academic_year = item.get("academic_year")
            term_name = item.get("term_name")
            term_start_date = item.get("term_start_date")
            term_end_date = item.get("term_end_date")

            # Validate required fields
            if not academic_year or not term_name or not term_start_date or not term_end_date:
                return {
                    "statusCode": 400,
                    "message": "All fields (academic_year, term_name, term_start_date, term_end_date) are required"
                }

            # Create the Academic Term document
            term_doc = frappe.get_doc({
                "doctype": "Academic Term",
                "academic_year": academic_year,
                "term_name": term_name,
                "term_start_date": term_start_date,
                "term_end_date": term_end_date,
            })

            term_doc.insert(ignore_permissions=True)
            created_terms.append({
                "name": term_doc.name,
                "academic_year": academic_year,
                "term_name": term_name,
                "term_start_date": term_start_date,
                "term_end_date": term_end_date
            })

        frappe.db.commit()

        return {
            "statusCode": 200,
            "message": "{Academic Terms created successfully",
            "data": created_terms
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Create Academic Term Error")
        return {
            "statusCode": 500,
            "message": f"An error occurred: {str(e)}"
        }

#getting  accademic terms
@frappe.whitelist(allow_guest=True)
def get_academic_terms():
    """
    API endpoint to fetch all Academic Terms or filter by academic_year.
    Requires authentication via token_required().
    """
    user = token_required()
    try:
        academic_year = frappe.form_dict.get("academic_year")

        filters = {}
        if academic_year:
            filters["academic_year"] = academic_year

        terms = frappe.get_all(
            "Academic Term",
            filters=filters,
            fields=["name", "academic_year", "term_name", "term_start_date", "term_end_date"],
            order_by="term_start_date asc"
        )

        if not terms:
            return {
                "statusCode": 404,
                "message": "No academic terms found"
            }

        return {
            "statusCode": 200,
            "message": "Academic Terms fetched successfully",
            "data": terms
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Get Academic Terms Error")
        return {
            "statusCode": 500,
            "message": f"An error occurred: {str(e)}"
        }

#updating  accademic term
@frappe.whitelist(allow_guest=True)
def update_academic_term():
    """
    API endpoint to update one or multiple Academic Terms.
    Requires authentication via token_required().
    Payload must be a list of term objects with the 'name' field.
    """
    user = token_required()
    username = user.get("user")
    roles = user.get("roles", [])

    # Authorization check
    if "Instructor" not in roles and "Education Manager" not in roles:
        return {
            "statusCode": 403,
            "message": "You are not authorized to update an academic term"
        }

    try:
        data = json.loads(frappe.request.data)

        # Ensure data is a list
        if not isinstance(data, list):
            return {
                "statusCode": 400,
                "message": "Payload must be a list of academic terms"
            }

        updated_terms = []

        for item in data:
            term_name = item.get("name")
            if not term_name:
                return {
                    "statusCode": 400,
                    "message": "Each item must include the 'name' field of the Academic Term to update"
                }

            # Fetch the existing term
            if not frappe.db.exists("Academic Term", term_name):
                return {
                    "statusCode": 404,
                    "message": f"Academic Term '{term_name}' does not exist"
                }

            term_doc = frappe.get_doc("Academic Term", term_name)

            # Update fields if provided
            if item.get("academic_year"):
                term_doc.academic_year = item.get("academic_year")

            if item.get("term_name"):
                term_doc.term_name = item.get("term_name")

            if item.get("term_start_date"):
                term_doc.term_start_date = item.get("term_start_date")

            if item.get("term_end_date"):
                term_doc.term_end_date = item.get("term_end_date")

            # Save updates
            term_doc.save(ignore_permissions=True)

            updated_terms.append({
                "name": term_doc.name,
                "academic_year": term_doc.academic_year,
                "term_name": term_doc.term_name,
                "term_start_date": term_doc.term_start_date,
                "term_end_date": term_doc.term_end_date
            })

        frappe.db.commit()

        return {
            "statusCode": 200,
            "message": " Academic Term updated successfully",
            "data": updated_terms
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Update Academic Term Error")
        return {
            "statusCode": 500,
            "message": f"An error occurred: {str(e)}"
        }

#getting departments created by user
@frappe.whitelist(allow_guest=True)
def get_departments():
    """
    API endpoint to fetch all Departments.
    Returns only department_name, company, and the document name.
    Requires authentication via token_required().
    """
    user = token_required()

    try:

        departments = frappe.get_all(
            "Department",
            fields=["name", "department_name", "company"],
            order_by="creation desc"
        )

        if not departments:
            return {
                "statusCode": 404,
                "message": "No departments found"
            }

        return {
            "statusCode": 200,
            "message": "Departments fetched successfully",
            "data": departments
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Get Departments Error")
        return {
            "statusCode": 500,
            "message": f"An error occurred: {str(e)}"
        }


#creating student admission
@frappe.whitelist(allow_guest=True)
def create_student_admission():
    """
    Creates one or multiple Student Admission records.

    Accepts either:
    - A single JSON object
    - Or a list of objects for bulk creation

    Example payload for bulk creation:
    [
        {
            "title": "2025 Intake A",
            "academic_year": "2025",
            "admission_start_date": "2025-10-17",
            "admission_end_date": "2025-10-31",
            "introduction": "Intro A",
            "enable_admission_application": 1,
            "program_details": [
                {"program": "Grade 3", "min_age": 7, "max_age": 8, "description": "Sample", "application_fee": 200}
            ]
        },
        {
            "title": "2025 Intake B",
            "academic_year": "2025",
            "admission_start_date": "2025-11-01",
            "admission_end_date": "2025-11-30",
            "introduction": "Intro B",
            "enable_admission_application": 1,
            "program_details": [
                {"program": "Grade 4", "min_age": 8, "max_age": 9, "description": "Sample", "application_fee": 250}
            ]
        }
    ]
    """
    user = token_required()

    try:
        data = json.loads(frappe.request.data)

        # Ensure data is always a list for easier handling
        if isinstance(data, dict):
            data = [data]

        created_records = []

        for item in data:
            # Validate mandatory fields
            if not item.get("title") or not item.get("academic_year"):
                frappe.local.response["http_status_code"] = 400
                return {
                    "statusCode": 400,
                    "message": "Both 'title' and 'academic_year' are required for all records."
                }

            # Check for duplicate title
            if frappe.db.exists("Student Admission", item.get("title")):
                continue  # Skip duplicates in bulk mode

            # Create new admission record
            admission = frappe.new_doc("Student Admission")
            admission.title = item.get("title")
            admission.academic_year = item.get("academic_year")
            admission.admission_start_date = item.get("admission_start_date")
            admission.admission_end_date = item.get("admission_end_date")
            admission.introduction = item.get("introduction")
            admission.enable_admission_application = item.get("enable_admission_application", 0)

            # Add child table records
            for prog in item.get("program_details", []):
                admission.append("program_details", {
                    "program": prog.get("program"),
                    "min_age": prog.get("min_age"),
                    "max_age": prog.get("max_age"),
                    "description": prog.get("description"),
                    "application_fee": prog.get("application_fee")
                })

            admission.insert(ignore_permissions=True)
            created_records.append({
                "title": admission.title,
                "admission_name": str(admission.name)
            })

        frappe.db.commit()

        if not created_records:
            frappe.local.response["http_status_code"] = 409
            return {
                "statusCode": 409,
                "message": "No new records created (duplicates or invalid data)."
            }

        frappe.local.response["http_status_code"] = 201
        return {
            "statusCode": 201,
            "message": "Student Admission record(s) created successfully.",
            "records": created_records
        }

    except frappe.DuplicateEntryError:
        frappe.db.rollback()
        frappe.local.response["http_status_code"] = 409
        return {
            "statusCode": 409,
            "message": "Duplicate entry detected. Please use unique titles."
        }

    except frappe.ValidationError as e:
        frappe.db.rollback()
        frappe.local.response["http_status_code"] = 422
        return {
            "statusCode": 422,
            "message": "Validation failed. Please check your input.",
            "error": str(e)
        }

    except Exception as e:
        frappe.db.rollback()
        frappe.log_error(str(e), "Error Creating Student Admission (Bulk)")
        frappe.local.response["http_status_code"] = 500
        return {
            "statusCode": 500,
            "message": "An unexpected error occurred while creating Student Admissions.",
            "error": str(e)
        }


#creating guardian and user account
@frappe.whitelist(allow_guest=True)
def create_guardian():
    """
    API endpoint to create Guardian records and linked User accounts.
    Accepts a single object or list of guardians.
    Each guardian can be identified uniquely by email_address or mobile_number.
    """
    user = token_required()

    try:
        data = json.loads(frappe.request.data)
        if not isinstance(data, list):
            data = [data]

        created_guardians = []
        duplicates = []
        errors = []

        for item in data:
            guardian_name = item.get("guardian_name")
            email = item.get("email_address")
            mobile = item.get("mobile_number")

            if not guardian_name or not (email or mobile):
                errors.append(f"Missing guardian_name or contact for {guardian_name}")
                continue

            # 🔍 Check for duplicates by email or mobile
            existing_guardian = None
            if email:
                existing_guardian = frappe.db.exists("Guardian", {"email_address": email})
            if not existing_guardian and mobile:
                existing_guardian = frappe.db.exists("Guardian", {"mobile_number": mobile})

            if existing_guardian:
                duplicates.append(email or mobile)
                continue

            # Create Guardian
            guardian = frappe.new_doc("Guardian")
            guardian.guardian_name = guardian_name
            guardian.email_address = email
            guardian.mobile_number = mobile
            guardian.alternate_number = item.get("alternate_number")
            guardian.date_of_birth = item.get("date_of_birth")
            guardian.education = item.get("education")
            guardian.occupation = item.get("occupation")
            guardian.work_address = item.get("work_address")
            guardian.save(ignore_permissions=True)

            # Create or reuse a Frappe User for this Guardian
            user_id = None

            # Try finding existing user by email or mobile
            if email:
                user_id = frappe.db.exists("User", {"email": email})
            if not user_id and mobile:
                user_id = frappe.db.exists("User", {"username": mobile})

            if not user_id:
                # Create new user
                new_user = frappe.get_doc({
                    "doctype": "User",
                    "first_name": guardian_name,
                    "email": email if email else f"{mobile}@autogen.local",
                    "username": mobile if mobile else email,
                    "send_welcome_email": 0,
                    "enabled": 1
                })
                new_user.insert(ignore_permissions=True)
                user_id = new_user.name

                # Assign Guardian role
                frappe.get_doc({
                    "doctype": "Has Role",
                    "parent": user_id,
                    "parentfield": "roles",
                    "parenttype": "User",
                    "role": "Guardian"
                }).insert(ignore_permissions=True)

            # Update Guardian with user_id
            guardian.db_set("user", user_id, update_modified=False)
            created_guardians.append(guardian.name)

        frappe.db.commit()

        if created_guardians and not duplicates:
            return {
                "statusCode": 200,
                "message": "Guardian(s) and linked User(s) created successfully"
            }

        elif created_guardians and duplicates:
            return {
                "statusCode": 201,
                "message": f"Some guardians were created successfully, but duplicates were skipped: {duplicates}"
            }

        elif duplicates and not created_guardians:
            return {
                "statusCode": 409,
                "message": f"All guardians already exist: {duplicates}"
            }

        elif errors:
            return {
                "statusCode": 400,
                "message": f"Some records had missing or invalid fields: {errors}"
            }

        else:
            return {
                "statusCode": 400,
                "message": "No valid guardian data found in request"
            }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Create Guardian Error")
        return {
            "statusCode": 500,
            "message": f"Server error occurred: {str(e)}"
        }


#student application creation
@frappe.whitelist(allow_guest=True)
def create_student_applicant():
    """
    Creates one or more Student Applicants.
    Accepts a single object or list of applicants.
    Auto-fills guardian details if guardian_name is provided.
    Returns structured response messages with status codes.
    """
    user = token_required()

    try:
        data = json.loads(frappe.request.data)
        if not isinstance(data, list):
            data = [data]

        created, duplicates, failed = [], [], []

        for item in data:
            email = item.get("student_email_id")
            phone = item.get("student_mobile_number")

            # Check for duplicates
            exists = frappe.db.exists("Student Applicant", {"student_email_id": email}) or \
                     frappe.db.exists("Student Applicant", {"student_mobile_number": phone})

            if exists:
                failed.append({
                    "message": "Duplicate applicant found"
                })
                continue

            try:
                applicant = frappe.new_doc("Student Applicant")
                applicant.first_name = item.get("first_name")
                applicant.middle_name = item.get("middle_name")
                applicant.last_name = item.get("last_name")
                applicant.application_date = item.get("application_date")
                applicant.application_status = item.get("application_status", "Applied")
                applicant.program = item.get("program")
                applicant.student_email_id = email
                applicant.student_mobile_number = phone
                applicant.academic_year = item.get("academic_year")
                applicant.academic_term = item.get("academic_term")
                applicant.student_category = item.get("student_category")
                applicant.student_admission = item.get("student_admission")
                applicant.paid = item.get("paid", 0)
                applicant.nationality = item.get("nationality")
                applicant.blood_group = item.get("blood_group")
                applicant.date_of_birth = item.get("date_of_birth")
                applicant.gender = item.get("gender")
                applicant.address_line_1 = item.get("address_line_1")
                applicant.city = item.get("city")
                applicant.country = item.get("country")

                # --- Guardians child table ---
                for g in item.get("guardians", []):
                    guardian_name = g.get("guardian_name")
                    relation = g.get("relation")  # e.g., Mother / Father

                    if not guardian_name:
                        raise Exception("Guardian name is required in guardians child table")

                    guardian_doc = None
                    if guardian_name:
                        guardian_doc = frappe.db.get_value(
                            "Guardian",
                            guardian_name,
                            ["guardian_name", "email_address", "mobile_number"],
                            as_dict=True
                        )

                    if guardian_doc:
                        applicant.append("guardians", {
                            "guardian": g.get("guardian_name"),
                            "guardian_name": guardian_doc.guardian_name,
                            "relation": relation or "Other",
                        })
                    else:
                        pass
                        # applicant.append("guardians", {
                        #     "guardian_name": guardian_name,
                        #     "relation": relation or "Other",
                        #     "email_address": g.get("email_address"),
                        #     "mobile_number": g.get("mobile_number")
                        # })

                applicant.insert(ignore_permissions=True)
                created.append(applicant.name)

            except Exception as e:
                failed.append({
                    "message": str(e)
                })

        if created:
            frappe.db.commit()
        else:
            frappe.db.rollback()

        # --- Response Handling ---
        if created and not failed and not duplicates:
            return {
                "statusCode": 201,
                "message": "Application(s) submitted successfully.",
            }
        return {
            "statusCode": 400,
            "message": failed
        }

    except Exception as e:
        frappe.db.rollback()
        return {
            "statusCode": 500,
            "message": "Server error while creating applicant(s).",
            "error": str(e)
        }

#getting  accademic terms
@frappe.whitelist(allow_guest=True)
def get_academic_terms():
    """
    API endpoint to fetch all Academic Terms or filter by academic_year.
    Requires authentication via token_required().
    """
    user = token_required()
    username = user.get("user")
    roles = user.get("roles", [])

    # Optional role restriction
    # if "Instructor" not in roles and "Education Manager" not in roles and "System Manager" not in roles:
    #     return {
    #         "statusCode": 403,
    #         "message": "You are not authorized to view academic terms"
    #     }

    try:
        #Extract query param correctly
        academic_year = frappe.form_dict.get("academic_year") or frappe.request.args.get("academic_year")

        filters = {}
        if academic_year:
            filters["academic_year"] = academic_year.strip()

        frappe.logger().info(f"Fetching academic terms with filters: {filters}")

        terms = frappe.get_all(
            "Academic Term",
            filters=filters,
            fields=["name", "academic_year", "term_name", "term_start_date", "term_end_date"],
            order_by="term_start_date asc"
        )

        if not terms:
            return {
                "statusCode": 404,
                "message": "No academic terms found for the provided filter"
            }

        return {
            "statusCode": 200,
            "message": "Academic Terms fetched successfully",
            "data": terms
        }

    except Exception as e:
        frappe.log_error(message=str(e), title="Get Academic Terms Error")
        return {
            "statusCode": 500,
            "message": f"An error occurred: {str(e)}"
        }

#getting student admission
@frappe.whitelist(allow_guest=True)
def get_student_admission():
    """
    Endpoint to fetch Student Admission records.
    - Fetches all records if no query params are passed.
    - If 'academic_year' or 'title' is passed, filters accordingly.
    Example:
      /api/method/school_app.services.rest.get_student_admission
      /api/method/school_app.services.rest.get_student_admission?academic_year=2025-2026
      /api/method/school_app.services.rest.get_student_admission?title=Grade 1 Admission
    """
    user = token_required()

    try:
        academic_year = frappe.form_dict.get("academic_year") or frappe.request.args.get("academic_year")
        filters = {}
        if academic_year:
            filters["academic_year"] = academic_year.strip()
        admissions = frappe.get_all(
            "Student Admission",
            filters=filters,
            fields=[
                "name",
                "title",
                "academic_year",
                "admission_start_date",
                "admission_end_date",
                "enable_admission_application",
                "introduction"
            ],
            order_by="creation desc"
        )

        frappe.log_error("info", f"Fetched {len(admissions)} Student Admission records with filters: {filters}")

        # Attach child table (Student Admission Program)
        for adm in admissions:
            adm["programs"] = frappe.get_all(
                "Student Admission Program",
                filters={"parent": adm.name},
                fields=["program", "min_age", "max_age", "description", "application_fee"]
            )

        # If no records found
        if not admissions:
            return {
                "statusCode": 404,
                "message": "No Student Admission records found.",
                "admissions": []
            }

        # Success response
        return {
            "statusCode": 200,
            "message": "Student Admission records fetched successfully.",
            "admissions": admissions
        }

    except Exception as e:
        frappe.log_error(f"Error fetching Student Admission records: {str(e)}")
        return {
            "statusCode": 500,
            "message": f"Internal server error: {str(e)}",
            "admissions": []
        }


#approving/rejecting applicants
@frappe.whitelist(allow_guest=True)
def update_applicant_status():
    """
    Approve or reject Student Applicants.
    Payload: [{ "applicant": "APP-0001", "status": "Approved" }]
    """
    try:
        user = token_required()
        data = json.loads(frappe.request.data)

        if not data:
            return {"message": "applicant is required", "statusCode": 400}

        
        applicant_id = data.get("applicant")
        status = data.get("status")

        if not applicant_id or not status:
            return {"message": "Applicant ID and status are required for each item.", "statusCode": 400}

        try:
            doc = frappe.get_doc("Student Applicant", applicant_id)
            doc.application_status = status
            doc.save(ignore_permissions=True)
        except frappe.DoesNotExistError:
            return {"message": f"Applicant '{applicant_id}' does not exist.", "statusCode": 404}

        frappe.db.commit()
        return {"message": "Applicant status updated successfully.", "statusCode": 200}

    except json.JSONDecodeError:
        return {"message": "Invalid JSON payload.", "statusCode": 400}
    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Error updating applicant status")
        return {"message": f"An error occurred: {str(e)}", "statusCode": 500}

#enrolling approved applicants
@frappe.whitelist(allow_guest=True)
def enroll_approved_applicant():
    """
    Enrolls a single approved applicant into programs and courses,
    creates Student, User, Fees (optional), and sub GL Account.
    Handles concurrency and document modification errors safely.
    """
    import time
    try:
        user = token_required()
        data = json.loads(frappe.request.data)

        applicant_name = data.get("applicant")
        if not applicant_name:
            return {"statusCode": 400, "message": "Applicant ID is required"}

        applicant = frappe.get_doc("Student Applicant", applicant_name)

        # --- Validation ---
        if applicant.application_status == "Rejected":
            return {"statusCode": 400, "message": f"Applicant {applicant.name} has been Rejected"}

        if applicant.application_status == "Admitted":
            return {"statusCode": 400, "message": f"Applicant {applicant.name} is already Enrolled"}

        if applicant.application_status != "Approved":
            return {"statusCode": 400, "message": f"Applicant {applicant.name} must be Approved first"}

        full_name = " ".join(filter(None, [applicant.first_name, applicant.middle_name, applicant.last_name]))
        if not full_name or not applicant.student_email_id or not applicant.program:
            return {"statusCode": 400, "message": "Applicant missing mandatory details"}

        # --- 1. Create or Get Student ---
        student_doc_name = frappe.db.exists("Student", {"student_applicant": applicant.name})
        if student_doc_name:
            student_doc = frappe.get_doc("Student", student_doc_name)
        else:
            student_doc = frappe.new_doc("Student")
            student_doc.update({
                "first_name": applicant.first_name,
                "middle_name": applicant.middle_name,
                "last_name": applicant.last_name,
                "student_name": full_name,
                "student_email_id": applicant.student_email_id,
                "date_of_birth": applicant.date_of_birth,
                "gender": applicant.gender,
                "student_mobile_number": applicant.student_mobile_number,
                "student_applicant": applicant.name,
                "joining_date": frappe.utils.nowdate(),
                "blood_group": applicant.blood_group,
                "nationality": applicant.nationality,
                "program": applicant.program,
                "academic_year": applicant.academic_year,
                "academic_term": applicant.academic_term,
                "student_category": applicant.student_category,
                "address_line_1": applicant.address_line_1,
                "city": applicant.city,
            })
            student_doc.insert(ignore_permissions=True)
            frappe.db.commit()
            student_doc.reload()

            if hasattr(applicant, "guardians") and applicant.guardians:
                for guardian in applicant.guardians:
                    if not any(g.guardian == guardian.guardian for g in student_doc.guardians):
                        student_doc.append("guardians", {
                            "guardian": guardian.guardian,
                            "guardian_name": guardian.guardian_name,
                            "relation": guardian.relation,
                        })
                student_doc.save(ignore_permissions=True)
                frappe.db.commit()
                student_doc.reload()
        # --- 2. Create and Link User ---
        email = (applicant.student_email_id or "").strip().lower()

        if not email:
            frappe.log_error(f"Missing student email for applicant {applicant.name}", "Enroll Applicant Missing Email")
        else:
            existing_user = frappe.db.get_value("User", {"email": email}, "name")

            if not existing_user:
                current_year = applicant.academic_year.split("-")[0] if applicant.academic_year else frappe.utils.nowdate()[:4]
                password = f"{full_name.split()[0]}@{current_year}{frappe.utils.random_string(4)}"
                user_doc = frappe.get_doc({
                    "doctype": "User",
                    "email": email,
                    "first_name": full_name,
                    "send_welcome_email": 0,
                    "enabled": 1
                })
                user_doc.insert(ignore_permissions=True)

                frappe.utils.password.update_password(user_doc.name, password)
                frappe.log_error(f"Created new User {current_year} for Student {password}", "Enroll Applicant Log")
                send_welcome_email(email, full_name, password)

                if not frappe.db.exists("Has Role", {"parent": user_doc.name, "role": "Student"}):
                    user_doc.append("roles", {"role": "Student"})
                    user_doc.save(ignore_permissions=True)

                frappe.db.commit()
                user_name = user_doc.name
            else:
                user_name = existing_user

            student_doc.reload()
            student_doc.user = user_name
            student_doc.save(ignore_permissions=True)
            frappe.db.commit()

            frappe.log_error(f"Linked User {user_name} to Student {student_doc.name}", "Enroll Applicant Log")

        # --- 3. Program Enrollment ---
        program_enroll_name = frappe.db.exists("Program Enrollment", {
            "student": student_doc.name,
            "program": applicant.program,
            "academic_year": applicant.academic_year,
            "academic_term": applicant.academic_term
        })

        if program_enroll_name:
            program_enroll_doc = frappe.get_doc("Program Enrollment", program_enroll_name)
            program_enroll_doc.reload()
            if program_enroll_doc.docstatus == 0:
                try:
                    program_enroll_doc.submit()
                except frappe.TimestampMismatchError:
                    frappe.db.rollback()
                    program_enroll_doc.reload()
                    program_enroll_doc.submit()
        else:
            program_enroll_doc = frappe.new_doc("Program Enrollment")
            program_enroll_doc.update({
                "student": student_doc.name,
                "student_name": full_name,
                "program": applicant.program,
                "academic_year": applicant.academic_year,
                "academic_term": applicant.academic_term,
                "enrollment_date": frappe.utils.nowdate()
            })

            program_doc = frappe.get_doc("Program", applicant.program)
            if hasattr(program_doc, "courses"):
                for course in program_doc.courses:
                    if not getattr(course, "course", None):
                        continue
                    program_enroll_doc.append("courses", {
                        "course": course.course,
                        "course_name": frappe.db.get_value("Course", course.course, "course_name")
                    })

            program_enroll_doc.insert(ignore_permissions=True)
            student_name = applicant.first_name +" "+ applicant.middle_name +" "+ applicant.last_name,
            student_id = student_doc.name
            get_fee_structure_details(applicant.program,applicant.academic_year,applicant.academic_term,applicant.student_category,student_name,student_id)
            frappe.db.commit()
            program_enroll_doc.reload()

            # --- Auto-fill Fees child table ---
            try:
                fee_schedule_list = frappe.get_all(
                    "Fee Schedule",
                    filters={
                        "academic_term": applicant.academic_term,
                        "program": applicant.program
                    },
                    fields=["name", "due_date"]
                )

                if fee_schedule_list:
                    for fs in fee_schedule_list:
                        amount = 0

                        # Try getting total from Fee Structure (standard)
                        fee_structure_amount = frappe.db.get_value(
                            "Fee Structure",
                            {"fee_schedule": fs.name, "student_category": applicant.student_category},
                            "total_amount"
                        )

                        # If not found, try Fee Schedule Detail child table (custom setup)
                        if not fee_structure_amount:
                            fee_structure_amount = frappe.db.get_value(
                                "Fee Schedule Detail",
                                {"parent": fs.name, "student_category": applicant.student_category},
                                "amount"
                            )

                        if fee_structure_amount:
                            amount = fee_structure_amount

                        program_enroll_doc.append("fees", {
                            "academic_term": applicant.academic_term,
                            "fee_schedule": fs.name,
                            "student_category": applicant.student_category,
                            "due_date": fs.due_date,
                            "amount": amount or 0
                        })
                    program_enroll_doc.save(ignore_permissions=True)
                    
                    frappe.db.commit()
            except Exception as fee_error:
                frappe.log_error(frappe.get_traceback(), "Auto-fill Fees Table Error")

            # --- Now submit after fee rows are added ---
            try:
                program_enroll_doc.submit()
            except frappe.TimestampMismatchError:
                frappe.db.rollback()
                time.sleep(0.5)
                program_enroll_doc.reload()
                program_enroll_doc.submit()

        # --- 4. Course Enrollments ---
        for course_row in program_enroll_doc.courses:
            if not frappe.db.exists("Course Enrollment", {
                "program_enrollment": program_enroll_doc.name,
                "course": course_row.course,
                "student": student_doc.name
            }):
                ce = frappe.new_doc("Course Enrollment")
                ce.update({
                    "program_enrollment": program_enroll_doc.name,
                    "program": applicant.program,
                    "course": course_row.course,
                    "student": student_doc.name,
                    "student_name": full_name,
                    "enrollment_date": frappe.utils.nowdate()
                })
                ce.insert(ignore_permissions=True)
        frappe.db.commit()

        # --- 6. Create GL Account ---        
        company = frappe.db.get_single_value("Global Defaults", "default_company")
        receivable_account = frappe.db.get_value(
            "Account",
            {"account_type": "Receivable", "is_group": 1, "company": company},
            "name"
        )

        if company and receivable_account and not frappe.db.exists(
            "Account", {"account_name": student_doc.name, "company": company}
        ):
            acc = frappe.get_doc({
                "doctype": "Account",
                "account_name": student_doc.name,
                "parent_account": receivable_account,
                "company": company,
                "account_type": "Receivable",
                "is_group": 0
            })
            acc.insert(ignore_permissions=True)
            frappe.db.commit()

        frappe.db.set_value("Student Applicant", applicant.name, "application_status", "Admitted")
        frappe.db.commit()

        return {
            "statusCode": 200,
            "message": f"Student {student_doc.name} enrolled successfully.",
            "student": student_doc.name,
            "program_enrollment": program_enroll_doc.name
        }

    except Exception as e:
        frappe.db.rollback()
        frappe.log_error(frappe.get_traceback(), "Enroll Applicant Error")
        return {"statusCode": 500, "message": str(e)}


#creating student group with child tables
@frappe.whitelist(allow_guest=True)
def create_student_group():
    """
    API endpoint to create a Student Group with child tables:
    - students (student, student_name, active)
    - instructors (instructor, instructor_name)
    
    Returns:
        JSON: { "message": "...", "statusCode": ... }
    """
    user = token_required()
    try:
        # Parse incoming JSON data
        data = json.loads(frappe.request.data)
        
        # Validate required fields
        required_fields = ["academic_year", "group_based_on", "student_group_name"]
        for field in required_fields:
            if field not in data or not data[field]:
                return {
                    "message": f"Missing required field: {field}",
                    "statusCode": 400
                }

        # Create Student Group document
        student_group = frappe.get_doc({
            "doctype": "Student Group",
            "academic_year": data.get("academic_year"),
            "group_based_on": data.get("group_based_on"),
            "student_group_name": data.get("student_group_name"),
            "academic_term": data.get("academic_term"),
            "batch": data.get("batch"),
            "program": data.get("program"),
            "student_category": data.get("student_category"),
            "course": data.get("course"),
            "students": [],
            "instructors": []
        })

        # Add student child table entries
        for student in data.get("students", []):
            student_group.append("students", {
                "student": student.get("student"),
                "student_name": student.get("student_name"),
                "active": student.get("active", 1)
            })

        # Add instructor child table entries
        for instructor in data.get("instructors", []):
            student_group.append("instructors", {
                "instructor": instructor.get("instructor"),
                "instructor_name": instructor.get("instructor_name")
            })

        # Insert document
        student_group.insert(ignore_permissions=True)
        frappe.db.commit()

        return {
            "message": f"Student Group '{student_group.name}' created successfully",
            "statusCode": 200
        }

    except frappe.ValidationError as e:
        frappe.log_error(message=str(e), title="Validation Error: Student Group")
        return {"message": f"Validation Error: {str(e)}", "statusCode": 422}

    except Exception as e:
        frappe.log_error(message=frappe.get_traceback(), title="Student Group Creation Failed")
        return {"message": f"Error: {str(e)}", "statusCode": 500}

#creating student category
@frappe.whitelist(allow_guest=True)
def create_student_category():
    user = token_required()
    try:
        data = json.loads(frappe.request.data)
        # Handle bulk upload (list of categories)
        if isinstance(data, list):
            for item in data:
                if "category" not in item or not item["category"]:
                    return {
                        "message": "Missing required field: category in one or more entries",
                        "statusCode": 400
                    }

                student_category = frappe.get_doc({
                    "doctype": "Student Category",
                    "category": item.get("category"),
                })
                student_category.insert(ignore_permissions=True)

            frappe.db.commit()
            return {
                "message": "All student categories created successfully",
                "statusCode": 200
            }

        # Handle single upload (single category)
        elif isinstance(data, dict):
            if "category" not in data or not data["category"]:
                return {
                    "message": "Missing required field: category",
                    "statusCode": 400
                }

            student_category = frappe.get_doc({
                "doctype": "Student Category",
                "category": data.get("category"),
            })
            student_category.insert(ignore_permissions=True)
            frappe.db.commit()

            return {
                "message": f"Student Category '{student_category.name}' created successfully",
                "statusCode": 200
            }

        else:
            return {
                "message": "Invalid input format. Expected a JSON object or list.",
                "statusCode": 400
            }

    except frappe.ValidationError as e:
        frappe.log_error(message=str(e), title="Validation Error: Student Category")
        return {"message": f"Validation Error: {str(e)}", "statusCode": 422}

    except Exception as e:
        frappe.log_error(message=frappe.get_traceback(), title="Student Category Creation Failed")
        return {"message": f"Error: {str(e)}", "statusCode": 500}

#getting student categories
@frappe.whitelist(allow_guest=True)
def get_student_categories():
    """
    Fetch all student categories or a specific one by name.

    Example:
        /api/method/school_app.api.student.get_student_categories
        /api/method/school_app.api.student.get_student_categories?category=Boarding
    """
    import json

    try:
        user = token_required()

        # Get request data (works for both GET query and POST body)
        if frappe.request.method == "GET":
            category_name = frappe.form_dict.get("category")
        else:
            data = frappe.request.get_json(silent=True) or {}
            category_name = data.get("category")

        # If specific category name is provided
        if category_name:
            category = frappe.get_all(
                "Student Category",
                filters={"category": category_name},
                fields=["name", "category", "creation", "modified"]
            )
            if not category:
                return {
                    "message": f"Student Category '{category_name}' not found",
                    "statusCode": 404
                }

            return {
                "message": "Student Category fetched successfully",
                "data": category[0],
                "statusCode": 200
            }

        # If no query param, fetch ALL categories
        categories = frappe.get_all(
            "Student Category",
            fields=["name", "category", "creation", "modified"],
            order_by="creation desc"
        )

        # Handle case where no records exist
        if not categories:
            return {
                "message": "No Student Categories found",
                "data": [],
                "statusCode": 404
            }

        return {
            "message": "Student Categories fetched successfully",
            "data": categories,
            "statusCode": 200
        }

    except Exception as e:
        frappe.log_error(message=frappe.get_traceback(), title="Get Student Categories Failed")
        return {"message": f"Error: {str(e)}", "statusCode": 500}

    
#creating batch
@frappe.whitelist(allow_guest=True)
def create_batch_name():
    user = token_required()
    try:
        data = json.loads(frappe.request.data)
        # Handle bulk upload (list of categories)
        if isinstance(data, list):
            for item in data:
                if "batch_name" not in item or not item["batch_name"]:
                    return {
                        "message": "Missing required field: batch name in one or more entries",
                        "statusCode": 400
                    }

                student_category = frappe.get_doc({
                    "doctype": "Student Batch Name",
                    "batch_name": item.get("batch_name"),
                })
                student_category.insert(ignore_permissions=True)

            frappe.db.commit()
            return {
                "message": "batch name created successfully",
                "statusCode": 200
            }

        # Handle single upload (single category)
        elif isinstance(data, dict):
            if "batch_name" not in data or not data["batch_name"]:
                return {
                    "message": "Missing required field: batch name",
                    "statusCode": 400
                }

            student_category = frappe.get_doc({
                "doctype": "Student Batch Name",
                "batch_name": data.get("batch_name"),
            })
            student_category.insert(ignore_permissions=True)
            frappe.db.commit()

            return {
                "message": f"Batch Name '{student_category.name}' created successfully",
                "statusCode": 200
            }

        else:
            return {
                "message": "Invalid input format. Expected a JSON object or list.",
                "statusCode": 400
            }

    except frappe.ValidationError as e:
        frappe.log_error(message=str(e), title="Validation Error: Batch Name")
        return {"message": f"Validation Error: {str(e)}", "statusCode": 422}

    except Exception as e:
        frappe.log_error(message=frappe.get_traceback(), title="Batch Name Creation Failed")
        return {"message": f"Error: {str(e)}", "statusCode": 500}

#instructor creation
@frappe.whitelist(allow_guest=True)
def create_instructor():
    """
    API Endpoint to create one or more Instructors with their instructor_log child table.
    Supports single or bulk data input.
    Returns {message:"", statusCode}.
    """
    try:
        user = token_required()
        data = json.loads(frappe.request.data)

        # Allow single or multiple instructors
        instructors = data if isinstance(data, list) else [data]

        for item in instructors:
            try:
                # Validate required fields
                required_fields = ["instructor_name", "employee", "gender", "status"]
                for field in required_fields:
                    if field not in item or not item[field]:
                        return {
                            "message": f"Missing or empty field: {field}",
                            "statusCode": 400
                        }

                # Create Instructor document
                instructor_doc = frappe.get_doc({
                    "doctype": "Instructor",
                    "instructor_name": item["instructor_name"],
                    "employee": item["employee"],
                    "gender": item["gender"],
                    "status": item["status"],
                    "department": item["department"],
                })

                # Add child table entries (instructor_log)
                instructor_logs = item.get("instructor_log", [])
                for log in instructor_logs:
                    log_required = ["academic_year", "academic_term", "program", "course"]
                    for f in log_required:
                        if f not in log or not log[f]:
                            return {
                                "message": f"Missing or empty field in instructor_log: {f}",
                                "statusCode": 400
                            }

                    instructor_doc.append("instructor_log", {
                        "academic_year": log["academic_year"],
                        "academic_term": log["academic_term"],
                        "program": log["program"],
                        "course": log["course"]
                    })

                instructor_doc.insert(ignore_permissions=True)
                frappe.db.commit()

            except frappe.DuplicateEntryError:
                frappe.db.rollback()
                return {
                    "message": f"Instructor '{item.get('instructor_name')}' already exists.",
                    "statusCode": 409
                }

            except Exception as e:
                frappe.db.rollback()
                frappe.log_error(message=frappe.get_traceback(), title="Create Instructor Error")
                return {
                    "message": f"Failed to create instructor '{item.get('instructor_name')}': {str(e)}",
                    "statusCode": 500
                }

        # If all instructors processed successfully
        return {
            "message": "Instructor(s) created successfully.",
            "statusCode": 200
        }

    except Exception as e:
        frappe.db.rollback()
        frappe.log_error(message=frappe.get_traceback(), title="Create Instructor API Error")
        return {
            "message": f"Unexpected error: {str(e)}",
            "statusCode": 500
        }


#fee structure creation
@frappe.whitelist(allow_guest=True)
def create_fee_structure():
    """
    Create Fee Structure with components
    """
    try:
        user = token_required()
        data = frappe.request.get_json()

        fee_structure = frappe.new_doc("Fee Structure")
        fee_structure.program = data.get("program")
        fee_structure.academic_year = data.get("academic_year")
        fee_structure.academic_term = data.get("academic_term")
        fee_structure.receivable_account= data.get("receivable_account")
        fee_structure.student_category = data.get("student_category")
        fee_structure.company = data.get("company")

        for comp in data.get("components", []):
            fee_structure.append("components", {
                "fees_category": comp.get("fees_category"),
                "amount": comp.get("amount"),
                "discount": comp.get("discount"),
                "item":comp.get("fees_category"),
                "income_account": comp.get("income_account"),
                "selling_cost_center": comp.get("selling_cost_center"),
                "total": comp.get("total")
            })

        fee_structure.insert(ignore_permissions=True)
        fee_structure.submit()
        frappe.db.commit()
        

        return {"message": "Fee Structure created successfully", "statusCode": 200}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Fee Structure API Error")
        return {"message": str(e), "statusCode": 500}


#creating course schedule
@frappe.whitelist(allow_guest=True)
def create_course_schedule():
    """
    Create multiple Course Schedule records between start_date and end_date
    on selected days (e.g. Monday, Wednesday, Friday).
    
    Expected JSON fields:
    student_group, instructor, instructor_name, program, course, color,
    start_date, end_date, days, room, from_time, to_time, title
    """
    try:
        user = token_required()
        data = json.loads(frappe.request.data)

        # Handle single or multiple records
        if isinstance(data, dict):
            data = [data]

        for item in data:
            required_fields = [
                "student_group", "instructor", "instructor_name",
                "program", "course", "color", "schedule_date", "end_date",
                "days", "room", "from_time", "to_time", "title"
            ]

            # Validate required fields
            for field in required_fields:
                if field not in item or not item[field]:
                    return {"message": f"Missing field: {field}", "statusCode": 400}

            # Convert date strings to datetime
            start_date = datetime.strptime(item["schedule_date"], "%Y-%m-%d").date()
            end_date = datetime.strptime(item["end_date"], "%Y-%m-%d").date()
            selected_days = [day.strip().capitalize() for day in item["days"]]

            if start_date > end_date:
                return {"message": "start_date cannot be after end_date", "statusCode": 400}

            # Generate all schedule dates within range
            current_date = start_date
            created_count = 0
            while current_date <= end_date:
                weekday_name = current_date.strftime("%A")
                if weekday_name in selected_days:
                    # Create Course Schedule document
                    course_schedule = frappe.get_doc({
                        "doctype": "Course Schedule",
                        "student_group": item["student_group"],
                        "instructor": item["instructor"],
                        "instructor_name": item["instructor_name"],
                        "program": item["program"],
                        "course": item["course"],
                        "color": item["color"],
                        "schedule_date": current_date.strftime("%Y-%m-%d"),
                        "room": item["room"],
                        "from_time": item["from_time"],
                        "to_time": item["to_time"],
                        "title": item["title"]
                    })
                    course_schedule.insert(ignore_permissions=True)
                    created_count += 1
                current_date += timedelta(days=1)

            frappe.db.commit()

        return {
            "message": f"Course Schedule(s) created successfully for {created_count} date(s)",
            "statusCode": 200
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Course Schedule Creation Error")
        return {"message": f"Error: {str(e)}", "statusCode": 500}


#geting course schedules
@frappe.whitelist(allow_guest=True)
def get_course_schedules():
    """
    Fetch Course Schedule records using query parameters.

    Example:
    /api/method/school_app.api.get_course_schedules?
        instructor=EMP-001&
        student_group=Grade%201&
        course=Mathematics&
        start_date=2025-10-01&
        end_date=2025-10-31
    """
    try:
        user = token_required()

        # Get query params
        instructor = frappe.form_dict.get("instructor")
        student_group = frappe.form_dict.get("student_group")
        course = frappe.form_dict.get("course")
        start_date = frappe.form_dict.get("start_date")
        end_date = frappe.form_dict.get("end_date")

        # Build filters dynamically
        filters = {}

        if instructor:
            filters["instructor"] = instructor

        if student_group:
            filters["student_group"] = student_group

        if course:
            filters["course"] = course

        if start_date and end_date:
            filters["schedule_date"] = ["between", [start_date, end_date]]

        # Fetch records
        schedules = frappe.get_all(
            "Course Schedule",
            filters=filters,
            fields=[
                "name", "student_group", "instructor", "instructor_name",
                "program", "course", "color", "schedule_date",
                "room", "from_time", "to_time", "title", "creation"
            ],
            order_by="schedule_date asc"
        )

        if not schedules:
            return {"message": "No Course Schedules found", "statusCode": 404}

        return {
            "message": "Course Schedules fetched successfully",
            "statusCode": 200,
            "data": schedules
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Course Schedule Fetch Error")
        return {"message": f"Error: {str(e)}", "statusCode": 500}

#creating fee category
@frappe.whitelist(allow_guest=True)
def create_fee_category():
    """
    Create Fee Category with item defaults using backend defaults (company, receivable account, cost center)
    """
    try:
        user = token_required()
        data = frappe.request.get_json()

        fee_cat = frappe.new_doc("Fee Category")
        fee_cat.category_name = data.get("category_name")
        fee_cat.description = data.get("description")

        default_income_account = data.get("default_income_account")
        default_cost_center = data.get("default_cost_center")
    

        # Get the default company for the user
        default_company = frappe.defaults.get_user_default("Company")
        if not default_company:
            # fallback: get the first company in the system
            default_company = frappe.db.get_list("Company", limit=1)[0].name

        

        fee_cat.append("item_defaults", {
            "company": default_company,
            "income_account": default_income_account,
            "selling_cost_center": default_cost_center
        })

        fee_cat.insert(ignore_permissions=True)
        frappe.db.commit()

        return {"message": "Fee Category created successfully", "statusCode": 200}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Fee Category API Error")
        return {"message": str(e), "statusCode": 500}

#creating fee schedule
@frappe.whitelist(allow_guest=True)
def create_fee_schedule():
    """
    Create Fee Schedule manually (without using get_fee_schedule_from_fee_structure).
    """
    try:
        user = token_required()
        data = frappe.request.get_json()

        fee_structure_name = data.get("fee_structure")
        if not fee_structure_name:
            return {"message": "Fee Structure is required", "statusCode": 400}

        fee_structure = frappe.get_doc("Fee Structure", fee_structure_name)

        # --- Create new Fee Schedule ---
        fee_schedule = frappe.new_doc("Fee Schedule")
        fee_schedule.fee_structure = fee_structure.name
        fee_schedule.company = fee_structure.company
        fee_schedule.receivable_account = fee_structure.receivable_account
        fee_schedule.cost_center = fee_structure.cost_center
        fee_schedule.student_category = data.get("student_category") or fee_structure.student_category
        fee_schedule.posting_date = data.get("posting_date")
        fee_schedule.program = data.get("program") or fee_structure.program
        fee_schedule.due_date = data.get("due_date")
        fee_schedule.academic_year = data.get("academic_year")
        fee_schedule.academic_term = data.get("academic_term")

        # --- Add student groups ---
        for group in data.get("student_groups", []):
            fee_schedule.append("student_groups", {
                "student_group": group.get("student_group"),
                "total_students": group.get("total_students") or 0
            })

        # --- Add components manually ---
        total_amount = 0
        for comp in data.get("components", []):
            # Get details from Fee Structure if available
            matching = next((c for c in fee_structure.components if c.fees_category == comp.get("fees_category")), None)
            amount = float(comp.get("amount") or (matching.amount if matching else 0))
            discount = float(comp.get("discount") or 0)
            total = amount - (amount * discount / 100)
            total_amount += total

            fee_schedule.append("components", {
                "fees_category": comp.get("fees_category"),
                "amount": amount,
                "discount": discount,
                "total": total,
                "item":comp.get("fees_category"),
                "income_account": getattr(matching, "income_account", None),
                "cost_center": getattr(matching, "cost_center", fee_structure.cost_center),
            })

        fee_schedule.total_amount = total_amount
        

        # --- Save and submit ---
        fee_schedule.insert(ignore_permissions=True)
        fee_schedule.submit()
        create_fees(fee_schedule.name)
        frappe.db.commit()
       
        return {
            "message": "Fee Schedule created successfully",
            "name": fee_schedule.name,
            "statusCode": 200
        }

    except Exception as e:
        frappe.db.rollback()
        frappe.log_error(frappe.get_traceback(), "Fee Schedule API Error")
        return {"message": str(e), "statusCode": 500}


def parse_duration(duration_str):
    """Convert duration like '1d 2h 30m 15s' to total seconds."""
    pattern = r'(?:(\d+)d)?\s*(?:(\d+)h)?\s*(?:(\d+)m)?\s*(?:(\d+)s)?'
    match = re.match(pattern, duration_str.strip())
    if not match:
        return 0
    days, hours, minutes, seconds = [int(x) if x else 0 for x in match.groups()]
    return days*86400 + hours*3600 + minutes*60 + seconds

#creating fees invoices from fee schedule
def create_fees(fee_schedule_name):
    """
    Creates Sales Invoices for each student in Fee Schedule.
    Links each invoice to the Fee Schedule and updates status.
    """
    user = token_required()

    fee_schedule = frappe.get_doc("Fee Schedule", fee_schedule_name)

    # Ensure the Fee Schedule is submitted before invoicing
    if fee_schedule.docstatus != 1:
        frappe.throw("Fee Schedule must be submitted before creating invoices")

    created_invoices = []

    # Loop through student groups in the Fee Schedule
    for group in fee_schedule.student_groups:
        student_group = frappe.get_doc("Student Group", group.student_group)

        # Fetch all students in this group
        for student in student_group.get("students", []):
            student_id = student.student

            # Get student details
            student_doc = frappe.get_doc("Student", student_id)
            customer_name = student_doc.student_name

            # Create new Sales Invoice
            invoice = frappe.new_doc("Sales Invoice")
            invoice.customer = customer_name
            invoice.posting_date = nowdate()
            invoice.due_date = fee_schedule.due_date
            invoice.company = fee_schedule.company
            invoice.cost_center = fee_schedule.cost_center
            invoice.currency = fee_schedule.currency
            invoice.set_posting_time = 1
            invoice.naming_series = "SINV-.YYYY.-"
            invoice.remarks = f"Generated automatically from Fee Schedule {fee_schedule.name}"

            # Link back to Fee Schedule and Student
            invoice.fee_schedule = fee_schedule.name
            invoice.student = student_id
            invoice.student_name = customer_name

            # Add Fee Components as Invoice Items
            for comp in fee_schedule.components:
                item_row = invoice.append("items", {})
                item_row.item_code = comp.item
                item_row.description = comp.fees_category or comp.description
                item_row.qty = 1
                item_row.rate = comp.total
                item_row.amount = comp.total

            # Save and Submit Invoice
            invoice.insert(ignore_permissions=True)
            invoice.submit()

            # Append created invoice to list
            created_invoices.append(invoice.name)

    # --- After creating all invoices ---
    fee_schedule.status = "Invoice Created"
    fee_schedule.db_set("status", "Invoice Created")
    frappe.db.commit()

    return {
        "status": "success",
        "message": "Invoice(s) created and linked successfully.",
        "fee_schedule": fee_schedule.name,
        "invoices": created_invoices
    }


@frappe.whitelist(allow_guest=True)
def get_fee_structure_details(program,academic_year,academic_term,student_category,customer_name ,student_id):
    """
    Returns Fee Structure details and Fee Components based on
    program, academic year, term, and student category,
    and creates a valid Sales Invoice.
    """
    try:
        user = token_required()
        if not program or not academic_year or not academic_term or not customer_name:
            return {
                "message": "Program, academic_year, and academic_term,  student name are required.",
                "statusCode": 400
            }

        # --- Get Fee Structure ---
        fee_structure_doc = frappe.get_all(
            "Fee Structure",
            filters={
                "program": program,
                "academic_year": academic_year,
                "academic_term": academic_term,
                "student_category": student_category,
                "docstatus": 1
            },
            fields=[
                "name",
                "program",
                "academic_year",
                "academic_term",
                "student_category",
                "receivable_account",
                "total_amount",
                "company"
            ],
            order_by="creation desc",
            limit=1
        )

        if not fee_structure_doc:
            return {
                "message": "No matching Fee Structure found.",
                "statusCode": 404
            }

        fee_structure_doc = fee_structure_doc[0]

        # --- Get Company info ---
        company_currency = frappe.db.get_value(
            "Company", fee_structure_doc["company"], "default_currency"
        ) or "KES"

        default_income_account = frappe.db.get_value(
            "Company", fee_structure_doc["company"], "default_income_account"
        )
        default_receivable_account = frappe.db.get_value(
            "Company", fee_structure_doc["company"], "default_receivable_account"
        )

        # --- Get Components ---
        components = frappe.get_all(
            "Fee Component",
            filters={"parent": fee_structure_doc["name"]},
            fields=["fees_category", "amount", "discount","total"]
        )

        # --- Create Sales Invoice ---
        
        cost_center = frappe.db.get_value(
                "Company", fee_structure_doc["company"], "cost_center")
        invoice = frappe.new_doc("Sales Invoice")
        invoice.customer = customer_name
        invoice.company = fee_structure_doc["company"]
        invoice.posting_date = frappe.utils.nowdate()
        invoice.cost_center = cost_center
        invoice.due_date = frappe.utils.add_days(frappe.utils.nowdate(), 14)
        invoice.set_posting_time = 1
        invoice.naming_series = "SINV-.YYYY.-"
        invoice.remarks = f"Generated automatically from Fee Structure {fee_structure_doc['name']}"

        # Set accounting fields
        invoice.debit_to = fee_structure_doc.get("receivable_account") or default_receivable_account
        if not invoice.debit_to:
            frappe.throw("Receivable account missing in Fee Structure or Company settings.")

        # Set currency fields
        invoice.currency = company_currency
        invoice.conversion_rate = 1

        # Link back to Fee Structure and Student
        invoice.fee_structure = fee_structure_doc["name"]
        invoice.student = student_id
        invoice.student_name = customer_name

        # Add Fee Components
        for comp in components:
            base_amount = comp.get("amount") or 0
            discount = comp.get("discount") or 0
            amount_after_discount = base_amount - (base_amount * discount / 100)
            item_row = invoice.append("items", {})
            item_row.item_name = comp["fees_category"]
            item_row.description = comp["fees_category"]
            item_row.qty = 1
            item_row.rate = amount_after_discount
            item_row.amount = amount_after_discount
            item_row.income_account = default_income_account
            item_row.cost_center = cost_center

        # Save and submit invoice
        invoice.insert(ignore_permissions=True)
        invoice.submit()

  
        return {
            "message": "created invoice successfully",
            "statusCode": 200
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Get Fee Structure Details Error")
        return {
            "message": f"Unexpected error: {str(e)}",
            "statusCode": 500
        }


@frappe.whitelist(allow_guest=True)
def get_student_balance():
    """
    Returns the outstanding balance for a student based on their name.
    Expects JSON input: { "student_name": "Gideon Ashindu Maina" }
    """
    try:
        user = token_required()
        data = json.loads(frappe.request.data or "{}")
        student_name = data.get("student_name")

        if not student_name:
            frappe.throw("Student name is required")

        # Check if student exists
        student_exists = frappe.db.exists("Student", {"student_name": student_name})
        if not student_exists:
            frappe.throw(f"Student '{student_name}' not found")

        # Fetch all posted invoices for this student
        invoices = frappe.get_all(
            "Sales Invoice",
            filters={"customer_name": student_name, "docstatus": 1},
            fields=["name", "outstanding_amount"]
        )

        total_outstanding = sum([inv.outstanding_amount for inv in invoices])

        return {
            "student": student_name,
            "balance": total_outstanding
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Get Student Balance Error")
        return {"error": str(e)}

#create grading scale
@frappe.whitelist(allow_guest=True)
def create_grading_scale():
    """
    Create a Grading Scale from JSON payload:
    {
      "grading_scale_name": "Primary Scale",
      "description": "For primary school",
      "intervals": [
          {"grade_code": "A", "threshold": 80, "grade_description": "Excellent"},
          {"grade_code": "B", "threshold": 70, "grade_description": "Good"}
      ]
    }
    """
    try:
        # Parse raw JSON data from request
        user = token_required()
        data = frappe.request.get_json()


        grading_scale_name = data.get("grading_scale_name")
        description = data.get("description")
        intervals = data.get("intervals", [])

        print(f"my  request  data {data.get("intervals")}")
        for i in intervals:
            print(f"my  request  data grade {i.get("threshold")}")


        # Basic validation
        if not grading_scale_name:
            return {"message": "grading_scale_name is required", "statusCode": 400}

        if not intervals or not isinstance(intervals, list):
            return {"message": "At least one interval is required", "statusCode": 400}

        # Check if grading scale exists
        if frappe.db.exists("Grading Scale", grading_scale_name):
            return {"message": f"Grading Scale '{grading_scale_name}' already exists", "statusCode": 400}

        # Create parent document
        grading_scale = frappe.new_doc("Grading Scale")
        grading_scale.grading_scale_name = grading_scale_name
        grading_scale.description = description

        # Add child table entries
        for i in intervals:
            # if not i["grade_code"] or not i["threshold"]:
            #     return {"message": "Each interval must have grade_code and threshold", "statusCode": 400}

            grading_scale.append("intervals", {
                "grade_code": i["grade_code"],
                "threshold": int(i["threshold"]),
                "grade_description": i.get("grade_description", "")
            })

        grading_scale.insert(ignore_permissions=True)
        grading_scale.submit()
        frappe.db.commit()

        return {"message": f"Grading Scale '{grading_scale_name}' created successfully", "statusCode": 200}

    except json.JSONDecodeError:
        return {"message": "Invalid JSON format", "statusCode": 400}
    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Grading Scale API Error")
        return {"message": f"Error: {str(e)}", "statusCode": 400}


#creating assesment criteria
@frappe.whitelist(allow_guest=True)
def create_assessment_criteria():
    """
    Create a new Assessment Criteria from JSON input.
    Expected JSON Body:
    {
        "assessment_criteria": "Class Participation",
        "": "criteria group"
    }
    """
    try:
        # Get JSON data from request
        user = token_required()
        data = frappe.request.get_json()
        if not data:
            return {"message": "Missing JSON body", "statusCode": 400}

        # Extract fields
        criteria_name = data.get("assessment_criteria")
        group = data.get("group")

        if not criteria_name:
            return {"message": "criteria_name is required", "statusCode": 400}

        # Create document
        doc = frappe.get_doc({
            "doctype": "Assessment Criteria",
            "assessment_criteria": criteria_name,
            "assessment_criteria_group": group
        })
        doc.insert(ignore_permissions=True)
        frappe.db.commit()

        return {"message": _("Assessment Criteria created successfully"), "statusCode": 200}

    except frappe.DuplicateEntryError:
        return {"message": _("Assessment Criteria already exists"), "statusCode": 400}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Create Assessment Criteria Error")
        return {"message": str(e), "statusCode": 401}


@frappe.whitelist(allow_guest=True)
def get_assessment_criteria_list():
    """
    GET /api/method/school_app.school_app.api.assessment_api.get_assessment_criteria_list
    """
    try:
        user = token_required()
        criteria = frappe.get_all(
            "Assessment Criteria",
            fields=["name", "assessment_criteria", "assessment_criteria_group"]
        )
        return {"message": "Fetched successfully", "statusCode": 200, "data": criteria}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Get Assessment Criteria List Error")
        return {"message": str(e), "statusCode": 401}
    
#creating assesment criterial group
@frappe.whitelist(allow_guest=True)
def create_assessment_criteria_group():
    """
    Create a new Assessment Criteria Group from JSON input.
    Expected JSON Body:
    {
        "assessment_criteria_group": "Mid Term Evaluation"
    }
    """
    try:
        user = token_required()  # your auth function
        data = frappe.request.get_json()
        if not data:
            return {"message": "Missing JSON body", "statusCode": 400}

        group_name = data.get("assessment_criteria_group")

        if not group_name:
            return {"message": "assessment_criteria_group is required", "statusCode": 400}

        # Create document
        doc = frappe.get_doc({
            "doctype": "Assessment Criteria Group",
            "assessment_criteria_group": group_name,
        })
        doc.insert(ignore_permissions=True)
        frappe.db.commit()

        return {"message": "Assessment Criteria Group created successfully", "statusCode": 200}

    except frappe.DuplicateEntryError:
        return {"message": "Assessment Criteria Group already exists", "statusCode": 400}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Create Assessment Criteria Group Error")
        return {"message": str(e), "statusCode": 401}

@frappe.whitelist(allow_guest=True)
def get_assessment_criteria_group_list():
    """
    GET /api/method/school_app.school_app.api.assessment_api.get_assessment_criteria_group_list
    """
    try:
        user = token_required()
        groups = frappe.get_all(
            "Assessment Criteria Group",
            fields=["name", "assessment_criteria_group"]
        )
        return {"message": "Fetched successfully", "statusCode": 200, "data": groups}
    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Get Assessment Criteria Group List Error")
        return {"message": str(e), "statusCode": 401}

#assesment group
@frappe.whitelist(allow_guest=True)
def create_assessment_group():
    """
    Create a new Assessment Group.

    Expected JSON body:
    {
        "assessment_group_name": "Mathematics",
        "parent_assessment_group": "Mid Term"
    }

    Returns:
    {
        "message": "Assessment Group created successfully",
        "statusCode": 200
    }
    """
    try:
        user = token_required()  # optional if you use token auth
        data = frappe.request.get_json()
        if not data:
            return {"message": "Missing JSON body", "statusCode": 400}

        group_name = data.get("assessment_group_name")
        parent_group = data.get("parent_assessment_group")

        if not group_name:
            return {"message": "assessment_group_name is required", "statusCode": 400}

        # Create new Assessment Group
        doc = frappe.get_doc({
            "doctype": "Assessment Group",
            "assessment_group_name": group_name,
            "parent_assessment_group": parent_group
        })
        doc.insert(ignore_permissions=True)
        frappe.db.commit()

        return {"message": "Assessment Group created successfully", "statusCode": 200}

    except frappe.DuplicateEntryError:
        return {"message": "Assessment Group already exists", "statusCode": 400}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Create Assessment Group Error")
        return {"message": str(e), "statusCode": 401}

#getting assesment groups
@frappe.whitelist(allow_guest=True)
def get_assessment_groups():
    """
    Get all or a specific Assessment Group.

    Optional Query Params:
        ?name=<group_name>
        ?isGroup=1 or 0
    """
    try:
        user = token_required()

        # Use frappe.request.args to explicitly read query params
        name = frappe.request.args.get("name")
        is_group = frappe.request.args.get("isGroup")

        if is_group is not None:
            is_group = str(is_group).strip()

        # Fetch a specific group
        if name:
            doc = frappe.get_doc("Assessment Group", name)
            return {"message": "Success", "data": doc.as_dict(), "statusCode": 200}

        # Filter dynamically
        filters = {}
        if is_group in ("0", "1"):
            filters["is_group"] = frappe.utils.cint(is_group)

        groups = frappe.get_all(
            "Assessment Group",
            filters=filters,
            fields=["name", "assessment_group_name", "parent_assessment_group", "is_group"]
        )

        return {"message": "Success", "data": groups, "statusCode": 200}

    except frappe.DoesNotExistError:
        return {"message": "Assessment Group not found", "statusCode": 404}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Get Assessment Groups Error")
        return {"message": str(e), "statusCode": 401}

#creating assesment plan
@frappe.whitelist(allow_guest=True)
def create_assessment_plan():
    """
    Create a new Assessment Plan with Assessment Criteria child table.

    Expected JSON Body:
    {
        "student_group": "Class 8A",
        "assessment_name": "Mid Term Exam",
        "program": "Primary Education",
        "course": "Mathematics",
        "assessment_group": "Mid Term",
        "academic_year": "2025",
        "academic_term": "Term 1",
        "grading_scale": "Standard Grading",
        "schedule_date": "2025-02-14",
        "from_time": "09:00:00",
        "to_time": "11:00:00",
        "room": "Room 10",
        "examiner": "teacher1@example.com",
        "supervisor": "teacher2@example.com",
        "maximum_assessment_score": 100,
        "assessment_criteria": [
            {
                "assessment_criteria": "Problem Solving",
                "maximum_score": 40
            },
            {
                "assessment_criteria": "Accuracy",
                "maximum_score": 60
            }
        ]
    }
    """
    try:
        user = token_required()  # optional if you use token auth

        data = frappe.request.get_json()
        if not data:
            return {"message": "Missing JSON body", "statusCode": 400}

        # Validate required fields
        required_fields = ["student_group", "assessment_name", "program", "course"]
        missing = [f for f in required_fields if not data.get(f)]
        if missing:
            return {"message": f"Missing fields: {', '.join(missing)}", "statusCode": 400}

        # Build the Assessment Plan document
        doc = frappe.get_doc({
            "doctype": "Assessment Plan",
            "student_group": data.get("student_group"),
            "assessment_name": data.get("assessment_name"),
            "program": data.get("program"),
            "course": data.get("course"),
            "assessment_group": data.get("assessment_group"),
            "academic_year": data.get("academic_year"),
            "academic_term": data.get("academic_term"),
            "grading_scale": data.get("grading_scale"),
            "schedule_date": data.get("schedule_date"),
            "from_time": data.get("from_time"),
            "to_time": data.get("to_time"),
            "room": data.get("room"),
            "examiner": data.get("examiner"),
            "supervisor": data.get("supervisor"),
            "maximum_assessment_score": data.get("maximum_assessment_score"),
            # child table
            "assessment_criteria": [
                {
                    "assessment_criteria": c.get("assessment_criteria"),
                    "maximum_score": c.get("maximum_score")
                } for c in (data.get("assessment_criteria") or [])
            ]
        })

        doc.insert(ignore_permissions=True)
        frappe.db.commit()

        return {"message": "Assessment Plan created successfully", "statusCode": 200, "name": doc.name}

    except frappe.DuplicateEntryError:
        return {"message": "Assessment Plan already exists", "statusCode": 400}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Create Assessment Plan Error")
        return {"message": str(e), "statusCode": 401}

#getting  assesment plans 
@frappe.whitelist(allow_guest=True)
def get_assessment_plans():
    """
    Get all or a specific Assessment Plan.

    Optional Query Params:
        ?name=<assessment_plan_id>

    Returns:
    {
        "message": "Success",
        "data": [...],
        "statusCode": 200
    }
    """
    try:
        user = token_required()

        # Try both ways to get query param (handles both Postman & frontend calls)
        name = frappe.request.args.get("name") or frappe.form_dict.get("name")
        if name:
            name = name.strip()

        # Fetch a specific Assessment Plan (with child table)
        if name:
            doc = frappe.get_doc("Assessment Plan", name)
            data = doc.as_dict()
            return {"message": "Success", "data": data, "statusCode": 200}

        # Fetch all Assessment Plans (with child table for each)
        plan_names = frappe.get_all(
            "Assessment Plan",
            fields=["name"],
            order_by="creation desc"
        )

        all_plans = []
        for p in plan_names:
            doc = frappe.get_doc("Assessment Plan", p.name)
            all_plans.append(doc.as_dict())

        return {"message": "Success", "data": all_plans, "statusCode": 200}

    except frappe.DoesNotExistError:
        return {"message": "Assessment Plan not found", "statusCode": 404}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Get Assessment Plans Error")
        return {"message": str(e), "statusCode": 401}

#create assesment result   tool  for  recording   results
@frappe.whitelist(allow_guest=False)
def create_assessment_result():
    """
    Create Assessment Result document with grading logic applied.
    """
    try:
        user = token_required()
        data = frappe.request.get_json()

        grading_scale_doc = frappe.get_doc("Grading Scale", data.get("grading_scale"))
        grading_scale = grading_scale_doc.as_dict()

        details = data.get("details") or []

        # Prepare child table data
        assessment_result_details = []
        for d in details:
            score = flt(d.get("score"))
            max_s = flt(d.get("maximum_score"))

            

            # Compute grade (make sure you have defined this function)
            grade = get_grade_from_scale(grading_scale, score)

            assessment_result_details.append({
                "assessment_criteria": d.get("assessment_criteria"),
                "score": score
            })

        # Create parent document
        doc = frappe.get_doc({
            "doctype": "Assessment Result",
            "assessment_plan": data.get("assessment_plan"),
            "program": data.get("program"),
            "course": data.get("course"),
            "academic_year": data.get("academic_year"),
            "academic_term": data.get("academic_term"),
            "student": data.get("student"),
            "student_name": data.get("student_name"),
            "student_group": data.get("student_group"),
            "assessment_group": data.get("assessment_group"),
            "grading_scale": data.get("grading_scale"),
            "comment": data.get("comment")
        })

        # Append child records properly
        for row in assessment_result_details:
            doc.append("details", row)

        doc.insert(ignore_permissions=True)
        doc.submit()
        frappe.db.commit()

        return {
            "message": "Assessment Result created successfully",
            "statusCode": 200,
            "data": doc.name
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Create Assessment Result Error")
        return {"message": str(e), "statusCode": 400}

def get_grade_from_scale(grading_scale, percentage):
    """
    Helper function: returns grade from grading scale thresholds
    """
    for item in grading_scale.intervals:
        if percentage >= flt(item.threshold):
            print(f"my  grade scale is {item.grade_code}")
            return item.grade_code
    return "N/A"

#getting local holiday lists
@frappe.whitelist(allow_guest=True)
def get_local_holidays():
    """
    Fetches local holidays using the `holidays` Python library
    and returns them in a Holiday List-like structure.
    """
    try:
        user = token_required()
        data = json.loads(frappe.request.data or "{}")
        country = data.get("country")
        subdivision = data.get("subdivision")
        from_date = data.get("from_date")
        to_date = data.get("to_date")

        if not country:
            frappe.throw("Country is required")

        from_date = getdate(from_date)
        to_date = getdate(to_date)

        # Determine all years in range
        years = list(range(from_date.year, to_date.year + 1))

        # Fetch holidays for the given country and optional subdivision
        country_holidays = holidays.country_holidays(
            country,
            subdiv=subdivision or None,
            years=years
        )

        holiday_list = []
        for date, name in country_holidays.items():
            if from_date <= date <= to_date:
                holiday_list.append({
                    "holiday_date": str(date),
                    "description": name
                })

        return {
            "doctype": "Holiday List",
            "country": country,
            "subdivision": subdivision,
            "from_date": str(from_date),
            "to_date": str(to_date),
            "holidays": holiday_list,
            "total_holidays": len(holiday_list)
        }

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "get_local_holidays failed")
        frappe.throw(f"Error fetching local holidays: {e}")

#creating holiday list 
@frappe.whitelist(allow_guest=True)
def save_holiday_list():
    """
    Creates or updates a Holiday List with child holidays.
    Expected JSON:
    {
        "holiday_list_name": "2025 Public Holidays",
        "from_date": "2025-01-01",
        "to_date": "2025-12-31",
        "holidays": [
            {"holiday_date": "2025-01-01", "description": "New Year’s Day"},
            {"holiday_date": "2025-12-25", "description": "Christmas Day"}
        ]
    }
    Response:
    { "message": "Holiday List created successfully", "statusCode": 200 }
    """
    try:
        user = token_required()
        data = json.loads(frappe.request.data or "{}")

        holiday_list_name = data.get("holiday_list_name")
        from_date = data.get("from_date")
        to_date = data.get("to_date")
        holidays = data.get("holidays", [])

        # Validate required fields
        if not holiday_list_name or not from_date or not to_date:
            return {"message": "Missing required fields", "statusCode": 400}

        # Check if Holiday List already exists
        if frappe.db.exists("Holiday List", {"holiday_list_name": holiday_list_name}):
            holiday_list_doc = frappe.get_doc("Holiday List", {"holiday_list_name": holiday_list_name})
            holiday_list_doc.holidays = []  # clear existing holidays before updating
            message_text = "Holiday List updated successfully"
        else:
            holiday_list_doc = frappe.new_doc("Holiday List")
            holiday_list_doc.holiday_list_name = holiday_list_name
            message_text = "Holiday List created successfully"

        holiday_list_doc.from_date = from_date
        holiday_list_doc.to_date = to_date

        # Append holidays
        for h in holidays:
            if "holiday_date" in h and "description" in h:
                holiday_list_doc.append("holidays", {
                    "holiday_date": h["holiday_date"],
                    "description": h["description"]
                })

        holiday_list_doc.save(ignore_permissions=True)
        frappe.db.commit()

        return {"message": message_text, "statusCode": 200}

    except Exception as e:
        frappe.log_error(message=str(e), title="Save Holiday List Error")
        return {"message": f"Unexpected error: {str(e)}", "statusCode": 500}

#getting my  saved holidays
@frappe.whitelist(allow_guest=True)
def get_my_saved_holiday_list():
    """
    Fetch saved Holiday Lists with their holidays.
    
    Behavior:
      - If 'holiday_list_name' is provided → fetch that specific list.
      - If not provided → fetch all Holiday Lists.
    
    Example:
        /api/method/school_app.services.rest.get_my_saved_holiday_list
        /api/method/school_app.services.rest.get_my_saved_holiday_list?holiday_list_name=2025 Public Holidays

    Response (Single):
    {
        "message": "Success",
        "data": {
            "holiday_list_name": "2025 Public Holidays",
            "from_date": "2025-01-01",
            "to_date": "2025-12-31",
            "holidays": [...]
        },
        "statusCode": 200
    }

    Response (All):
    {
        "message": "Success",
        "data": [
            {
                "holiday_list_name": "2025 Public Holidays",
                "from_date": "2025-01-01",
                "to_date": "2025-12-31",
                "holidays": [...]
            },
            {
                "holiday_list_name": "2026 School Holidays",
                "from_date": "2026-01-01",
                "to_date": "2026-12-31",
                "holidays": [...]
            }
        ],
        "statusCode": 200
    }
    """
    import json

    try:
        # Get holiday_list_name from query params or request body
        holiday_list_name = frappe.form_dict.get("holiday_list_name")

        if not holiday_list_name:
            data = json.loads(frappe.request.data or "{}")
            holiday_list_name = data.get("holiday_list_name")

        # If name provided → fetch specific
        if holiday_list_name:
            if not frappe.db.exists("Holiday List", {"holiday_list_name": holiday_list_name}):
                return {"message": "Holiday List not found", "statusCode": 404}

            doc = frappe.get_doc("Holiday List", {"holiday_list_name": holiday_list_name})
            holidays_data = [
                {"holiday_date": h.holiday_date, "description": h.description}
                for h in doc.holidays
            ]

            response_data = {
                "holiday_list_name": doc.holiday_list_name,
                "from_date": doc.from_date,
                "to_date": doc.to_date,
                "holidays": holidays_data
            }

            return {"message": "Success", "data": response_data, "statusCode": 200}

        # If no name → fetch all
        all_lists = frappe.get_all("Holiday List", fields=["name", "holiday_list_name", "from_date", "to_date"])
        result = []

        for item in all_lists:
            doc = frappe.get_doc("Holiday List", item.name)
            holidays_data = [
                {"holiday_date": h.holiday_date, "description": h.description}
                for h in doc.holidays
            ]

            result.append({
                "holiday_list_name": doc.holiday_list_name,
                "from_date": doc.from_date,
                "to_date": doc.to_date,
                "holidays": holidays_data
            })

        return {"message": "Success", "data": result, "statusCode": 200}

    except Exception as e:
        frappe.log_error(message=str(e), title="Get My Saved Holiday List Error")
        return {"message": f"Unexpected error: {str(e)}", "statusCode": 500}

#marking  student attedance
@frappe.whitelist(allow_guest=True)
def mark_student_attendance():
    """
    API endpoint to record student attendance.

    Expected JSON input:
    {
        "student": "STUD-0001",
        "status": "Present",
        "date": "2025-10-19",
        "course_schedule": "CS-001",
        "student_group": "Group A",
        "link_nvfk": "12345"
    }

    Response:
    {
        "message": "Attendance marked successfully",
        "statusCode": 200
    }
    """
    try:
        # Parse JSON input
        user =token_required()
        data = json.loads(frappe.request.data or "{}")

        student = data.get("student")
        status = data.get("status")
        date = data.get("date") or nowdate()
        course_schedule = data.get("course_schedule")
        student_group = data.get("student_group")
        link_nvfk = data.get("link_nvfk")

        # Validate required fields
        if not student or not status:
            return {"message": "Student and status are required", "statusCode": 401}

        # Check if attendance already exists
        existing_attendance = frappe.db.exists(
            "Student Attendance",
            {
                "student": student,
                "date": date,
                "course_schedule": course_schedule,
            },
        )
        if existing_attendance:
            return {"message": "Attendance already marked for this student", "statusCode": 404}

        # Create Student Attendance document
        attendance = frappe.get_doc({
            "doctype": "Student Attendance",
            "student": student,
            "status": status,
            "date": date,
            "course_schedule": course_schedule,
            "student_group": student_group,
            "link_nvfk": link_nvfk,
        })
        attendance.insert(ignore_permissions=True)
        attendance.submit()
        frappe.db.commit()

        return {"message": "Attendance marked successfully", "statusCode": 200}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Student Attendance Error")
        return {"message": f"Unexpected error: {str(e)}", "statusCode": 500}

#getting student attedance (single  or  all)
@frappe.whitelist(allow_guest=True)
def get_student_attendance():
    """
    Fetch attendance records.

    If no student is provided → return all attendance records.
    If student is provided → return attendance for that specific student.

    Automatically includes 'course' from 'Course Schedule'.

    Example:
        /api/method/school_app.services.rest.get_student_attendance
        /api/method/school_app.services.rest.get_student_attendance?student=STUD-0001
    """
    import json

    try:
        user =token_required()
        # Try to get student from query params or JSON body
        data = {}
        if frappe.request.data:
            data = json.loads(frappe.request.data or "{}")

        student = frappe.form_dict.get("student") or data.get("student")

        filters = {}
        if student:
            filters["student"] = student

        # Fetch attendance records
        attendance_records = frappe.get_all(
            "Student Attendance",
            filters=filters,
            fields=[
                "student",
                "status",
                "date",
                "creation as created_on",
                "course_schedule",
                "student_group",
                "link_nvfk"
            ],
            order_by="date desc"
        )

        if not attendance_records:
            return {"message": "No attendance records found", "statusCode": 404}

        # Attach course name using course_schedule link
        for record in attendance_records:
            course = frappe.db.get_value("Course Schedule", record.course_schedule, "course")
            record["course"] = course or None

        return {"message": attendance_records, "statusCode": 200}

    except Exception as e:
        frappe.log_error(frappe.get_traceback(), "Get Student Attendance Error")
        return {"message": f"Unexpected error: {str(e)}", "statusCode": 500}

#saving student leave application and geting them 
@frappe.whitelist(allow_guest=True)
def student_leave_application():
    """
    Create or Fetch Student Leave Applications.
    ---
    If called with POST and JSON body, creates a new leave application.
    If called with GET and optional ?student=<student_id>, fetches applications.
    """

    import json

    # Handle GET Request
    if frappe.request.method == "GET":
        student = frappe.form_dict.get("student")

        filters = {}
        if student:
            filters["student"] = student

        # Fetch leave applications
        leave_apps = frappe.get_all(
            "Student Leave Application",
            filters=filters,
            fields=[
                "name",
                "student",
                "from_date",
                "to_date",
                "mark_as_present",
                "reason",
                "attendance_based_on",
                "student_group",
                "course_schedule",
                "creation as created_on"
            ],
            order_by="creation desc"
        )

        # 🔹 Add student name dynamically from Student doctype
        for app in leave_apps:
            if app.student:
                student_name = frappe.db.get_value("Student", app.student, "student_name")
                app["student_name"] = student_name or ""

        return {"message": "success", "data": leave_apps}

    # Handle POST Request
    elif frappe.request.method == "POST":
        try:
            data = json.loads(frappe.request.data or "{}")

            required_fields = [
                "student",
                "from_date",
                "to_date",
                "reason",
                "attendance_based_on",
            ]

            for field in required_fields:
                if not data.get(field):
                    frappe.throw(_(f"Missing required field: {field}"))

            doc = frappe.get_doc({
                "doctype": "Student Leave Application",
                "student": data.get("student"),
                "from_date": data.get("from_date"),
                "to_date": data.get("to_date"),
                "mark_as_present": data.get("mark_as_present"),
                "reason": data.get("reason"),
                "attendance_based_on": data.get("attendance_based_on"),
                "student_group": data.get("student_group"),
                "course_schedule": data.get("course_schedule"),
            })

            doc.insert(ignore_permissions=True)
            doc.submit()
            frappe.db.commit()

            return {"message": "Leave Application created successfully", "data": doc.as_dict()}

        except Exception as e:
            frappe.log_error(title="Student Leave Application Error", message=frappe.get_traceback())
            return {"error": str(e)}

    else:
        return {"error": "Invalid request method. Use GET or POST."}

#sending welcome email to new users
def send_welcome_email(email, first_name, password):
    """
    Sends a custom welcome email to a newly created user
    with their login credentials.
    """
    frappe.log_error(f"Created new send  mail  User {email} for Student {password}", "Enroll Applicant Log")

    try:
        subject = "Welcome to Our School Portal"
        message = f"""
            <p>Dear {first_name},</p>
            <p>Your account has been successfully created in our system.</p>
            <p><b>Login Details:</b></p>
            <ul>
                <li><b>Login ID:</b> {email}</li>
                <li><b>Password:</b> {password}</li>
            </ul>
            <p>Please log in and change your password immediately after your first login.</p>
            <p>Login here: <a href="{frappe.utils.get_url()}">{frappe.utils.get_url()}</a></p>
            <br>
            <p>Best regards,<br>Admissions Office</p>
        """

        frappe.sendmail(
            recipients=[email],
            subject=subject,
            message=message
        )

        frappe.logger().info(f"Welcome email sent to {email}")

    except Exception as e:
        frappe.log_error(
            message=frappe.get_traceback(),
            title=f"Failed to send welcome email to {email}"
        )



    







