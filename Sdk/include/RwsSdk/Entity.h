/**
 * @file Entity.h
 * @brief Authentication entities (users, roles, groups), their sets, and a JSON serializer.
 * @details Entities are visited through EntitySerializer. EntityJsonSerializer produces a TK4CPP::JSON value
 * with the name, description and members of each entity.
 */
#pragma once

#include <map>
#include <memory>
#include <string>
#include <type_traits>

#include "TK4CPP/JSON/Value.h"

namespace rws
{
	class Entity;

	class Role;
	class RoleSet;
	class User;
	class UserSet;
	class Group;
	class GroupSet;

	/// Visitor over the entities. Each visit() handles one entity type or one set.
	class EntitySerializer
	{
	public:
		virtual void visit(Role& element) = 0;      ///< Visits a role.
		virtual void visit(User& element) = 0;      ///< Visits a user.
		virtual void visit(Group& element) = 0;     ///< Visits a group.
		virtual void visit(RoleSet& element) = 0;   ///< Visits a set of roles.
		virtual void visit(UserSet& element) = 0;   ///< Visits a set of users.
		virtual void visit(GroupSet& element) = 0;  ///< Visits a set of groups.
	};

	/*class EntitySetSerializer {
	public:
		virtual void visit(RoleSet& element) = 0;
	};*/

	/// Serializes entities to JSON. Each visit() replaces result().
	class EntityJsonSerializer : public EntitySerializer
	{
	public:
		void visit(Role& element) override;     ///< Object with "name", "descr".
		void visit(User& element) override;     ///< Object with "name", "descr" and "roles".
		void visit(Group& element) override;    ///< Object with "name", "descr" and "users".
		void visit(RoleSet& element) override;  ///< Array of role objects.
		void visit(UserSet& element) override;  ///< Array of user objects.
		void visit(GroupSet& element) override; ///< Array of group objects.

		/// @return Value produced by the last visit() call.
		const TK4CPP::JSON::Value& result() const { return m_current; }
	private:
		TK4CPP::JSON::Value m_current;  ///< Result of the last visit.
	};

	/// Base class of the entities. An entity has a unique name and an optional description.
	class Entity
	{
	public:
		/// Creates an entity with a name and an empty description.
		/// Public so that the derived classes can be built with the factory methods below.
		/// @param name Unique name.
		Entity(const std::string& name);

		/// Creates an entity with a name and a description.
		/// @param name  Unique name.
		/// @param descr Description.
		Entity(const std::string& name, const std::string& descr);

		virtual ~Entity() = default;

		/// Creates a shared entity of type T, constructed from a name.
		/// @tparam T A class derived from Entity.
		/// @param name Unique name.
		template<typename T,
			typename = std::enable_if_t<std::is_base_of_v<Entity, T>>>
		static std::shared_ptr<T> create(const std::string& name)
		{
			return std::shared_ptr<T>(new T(name));
		}

		/// Creates a shared entity of type T, constructed from a name and a description.
		/// @tparam T A class derived from Entity.
		/// @param name  Unique name.
		/// @param descr Description.
		template<typename T,
			typename = std::enable_if_t<std::is_base_of_v<Entity, T>>>
		static std::shared_ptr<T> create(const std::string& name, const std::string& descr)
		{
			return std::shared_ptr<T>(new T(name, descr));
		}

		/// @return The unique name.
		const std::string& getName();
		/// @return The description.
		const std::string& getDescr();
		/// @param descr The new description.
		void setDescr(const std::string& descr);
		/// Passes the entity to a visitor.
		/// @param visitor The visitor.
		virtual void accept(EntitySerializer& visitor) = 0;
	private:
		std::string m_name{ "" };   ///< Unique name.
		std::string m_descr{ "" };  ///< Description.
	};

	/// Keyed collection of entities, ordered by name. Adding an entity with an existing name keeps the first one.
	/// @tparam T The entity type, a class derived from Entity.
	template<typename T>
	class EntitySet
	{
	public:
		EntitySet() {};

		/// Adds an entity. An existing entity with the same name is not replaced.
		/// @param elem The entity.
		/// @return @p elem.
		std::shared_ptr<T> add(std::shared_ptr<T> elem)
		{
			m_map.emplace(elem->getName(), elem);
			return elem;
		}

		/// @param key The entity name.
		/// @return true when an entity with that name exists.
		bool has(const std::string& key)
		{
			return m_map.contains(key);
		}

		/// @param key The entity name.
		/// @return The entity, or nullptr when it does not exist.
		std::shared_ptr<T> get(const std::string& key)
		{
			return		has(key)
				? m_map[key]
				: nullptr;
		}

		/// @return Iterator to the first (name, entity) pair, ordered by name.
		std::map<std::string, std::shared_ptr<T>>::iterator begin() { return m_map.begin(); }
		/// @return Iterator past the last (name, entity) pair.
		std::map<std::string, std::shared_ptr<T>>::iterator end() { return m_map.end(); }

		/// Passes the set to a visitor.
		/// @param visitor The visitor.
		virtual void accept(EntitySerializer& visitor) = 0;
	private:
		std::map<std::string, std::shared_ptr<T>> m_map;  ///< Entities by name.

	};

	/// A role: a named set of permissions, assigned to users.
	class Role : public Entity
	{
	public:
		using Entity::Entity;
		/// @param visitor The visitor.
		void accept(EntitySerializer& visitor) override;
	};

	/// Set of roles.
	class RoleSet : public EntitySet<Role>
	{

	public:
		/// @param visitor The visitor.
		void accept(EntitySerializer& visitor) override;

	};

	/// A user. The password is not part of the entity: it is checked by the authentication back end.
	class User : public Entity
	{
	public:
		using Entity::Entity;
		/// @return The roles of the user.
		std::shared_ptr<RoleSet> getRoles();
		/// @param rolename Role name.
		/// @return true when the user has the role.
		bool hasRole(const std::string& rolename);
		/// Adds a role to the user.
		/// @param role The role.
		/// @return false when the user already has a role with that name.
		bool addRole(std::shared_ptr<Role> role);
		/// @param visitor The visitor.
		void accept(EntitySerializer& visitor) override;

	private:
		std::shared_ptr<RoleSet> m_roles{ new RoleSet() };  ///< Roles of the user.
	};

	/// Set of users.
	class UserSet : public EntitySet<User>
	{

	public:
		/// @param visitor The visitor.
		void accept(EntitySerializer& visitor) override;

	};

	/// A group: a named set of users.
	class Group : public Entity
	{
	public:
		using Entity::Entity;
		/// @return The users of the group.
		std::shared_ptr<UserSet> getUsers();
		/// @param rolename User name.
		/// @return true when the user is in the group.
		bool hasUser(const std::string& rolename);
		/// Adds a user to the group.
		/// @param role The user.
		/// @return false when the group already has a user with that name.
		bool addUser(std::shared_ptr<User> role);
		/// @param visitor The visitor.
		void accept(EntitySerializer& visitor) override;

	private:
		std::shared_ptr<UserSet> m_users{ new UserSet() };  ///< Members of the group.
	};

	/// Set of groups.
	class GroupSet : public EntitySet<Group>
	{

	public:
		/// @param visitor The visitor.
		void accept(EntitySerializer& visitor) override;

	};
}
